from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ironshield.posture.comparison import compare_snapshots
from ironshield.posture.contracts import PostureSettingDefinition
from ironshield.posture.integration import project_posture_collection
from ironshield.posture.models import (
    MachineContext,
    MonitorResult,
    PostureAuditEntry,
    PostureCollectionResult,
    PostureSetting,
    PostureSnapshot,
    ProviderCoverage,
    SettingState,
)
from ironshield.posture.scoring import calculate_posture_score
from ironshield.posture.service import PostureService
from ironshield.posture.storage import PostureStorage
from ironshield.workspace import WorkspaceStore


MACHINE = MachineContext("HOST", "machine-hash", "AMD64", "Windows 11", "10.0", "26100", "boot-1")


def _snapshot(snapshot_time: str, enabled: bool) -> PostureSnapshot:
    setting = PostureSetting.create(
        "device.secure_boot",
        "Platform Security",
        "Secure Boot",
        SettingState.ENABLED if enabled else SettingState.DISABLED,
        enabled,
        "Firmware API",
        monitor_id="secure-boot",
    )
    score = calculate_posture_score([setting])
    return PostureSnapshot.create(
        MACHINE,
        [setting],
        [ProviderCoverage("secure-boot", "Collected", sources=("Firmware API",), collected_at=snapshot_time)],
        score.score,
        score.coverage_percent,
        score.known_weight,
        score.applicable_weight,
        score.deductions,
        collected_at=snapshot_time,
    )


class CountingWorkspace(WorkspaceStore):
    def __init__(self, path: Path) -> None:
        self.save_calls = 0
        super().__init__(path)

    def save(self) -> None:
        self.save_calls += 1
        super().save()


class PostureIntegrationTests(unittest.TestCase):
    def test_collection_lifecycle_survives_identical_partial_and_reload(self) -> None:
        class SequenceMonitor:
            monitor_id = "secure-boot"
            setting_definitions = (
                PostureSettingDefinition("device.secure_boot", "Platform Security", "Secure Boot"),
            )

            def __init__(self) -> None:
                self.states: list[bool | Exception] = [True, False, False, PermissionError("fixture denied")]

            def collect(self, _context, _cancel_event=None):
                value = self.states.pop(0)
                if isinstance(value, Exception):
                    raise value
                return MonitorResult.create("secure-boot", [_setting_for_lifecycle(value)], "Collected", sources=("fixture",))

        def _setting_for_lifecycle(enabled: bool) -> PostureSetting:
            return PostureSetting.create(
                "device.secure_boot",
                "Platform Security",
                "Secure Boot",
                SettingState.ENABLED if enabled else SettingState.DISABLED,
                enabled,
                "fixture",
                monitor_id="secure-boot",
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            posture_store = PostureStorage(root / "posture")
            workspace = WorkspaceStore(root / "workspace.json")
            moments = iter(
                datetime(2026, 7, 19, hour, 0, tzinfo=timezone.utc)
                for hour in (18, 19, 20, 21)
            )
            service = PostureService(
                [SequenceMonitor()],
                posture_store,
                lambda: MACHINE,
                clock=lambda: next(moments),
            )

            healthy = service.collect()
            degraded = service.collect()
            identical = service.collect()
            partial = service.collect()
            for result in (healthy, degraded, identical, partial):
                project_posture_collection(workspace, result)

            reloaded = PostureStorage(root / "posture")
            snapshots = reloaded.list_snapshots()
            self.assertEqual(len(snapshots), 4)
            self.assertEqual(healthy.changes, ())
            self.assertEqual(len(degraded.changes), 1)
            self.assertEqual(identical.changes, ())
            self.assertFalse(partial.complete)
            self.assertEqual(partial.snapshot.setting_map["device.secure_boot"].state, SettingState.UNAVAILABLE)
            self.assertTrue(reloaded.validate_snapshot_index().valid)
            self.assertTrue(reloaded.validate_audit_chain().valid)
            self.assertEqual(len(reloaded.iter_audit_records()), 2)

    def test_degradation_projects_compact_evidence_and_triage_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = CountingWorkspace(Path(temp_dir) / "workspace.json")
            before = _snapshot("2026-07-19T20:00:00+00:00", True)
            after = _snapshot("2026-07-19T21:00:00+00:00", False)
            changes = tuple(compare_snapshots(before, after))
            audits = tuple(PostureAuditEntry.from_change(change) for change in changes)
            result = PostureCollectionResult(after, changes, audits)

            first = project_posture_collection(workspace, result)
            second = project_posture_collection(workspace, result)

            self.assertEqual(first, second)
            self.assertEqual(len(first.evidence_ids), 1)
            self.assertEqual(len(first.triage_ids), 1)
            self.assertEqual(len([item for item in workspace.evidence.values() if item.type == "PostureChange"]), 1)
            self.assertEqual(len([record for record in workspace.triage.values() if record.kind == "Posture"]), 1)
            evidence = workspace.evidence[first.evidence_ids[0]]
            self.assertEqual(evidence.metadata["authoritative_store"], "posture")
            self.assertEqual(evidence.metadata["snapshot_before_id"], before.snapshot_id)
            self.assertNotIn("settings", evidence.metadata)
            self.assertEqual(workspace.save_calls, 2)

    def test_improvement_remains_timeline_evidence_without_triage(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = WorkspaceStore(Path(temp_dir) / "workspace.json")
            before = _snapshot("2026-07-19T20:00:00+00:00", False)
            after = _snapshot("2026-07-19T21:00:00+00:00", True)
            changes = tuple(compare_snapshots(before, after))
            result = PostureCollectionResult(after, changes, tuple(PostureAuditEntry.from_change(change) for change in changes))

            projection = project_posture_collection(workspace, result)

            self.assertEqual(len(projection.evidence_ids), 1)
            self.assertEqual(projection.triage_ids, ())
            evidence = workspace.evidence[projection.evidence_ids[0]]
            self.assertEqual(evidence.risk_level, "Clean")
            self.assertEqual(evidence.metadata["change_direction"], "Positive Improvement")
            self.assertTrue(any(entry.kind == "PostureChange" for entry in workspace.timeline_entries()))

    def test_exclusion_projection_keeps_raw_path_only_in_authoritative_posture_audit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = WorkspaceStore(Path(temp_dir) / "workspace.json")
            sensitive_path = r"C:\Users\Alice\SensitiveProject"

            def snapshot(timestamp: str, exclusions: list[str]) -> PostureSnapshot:
                setting = PostureSetting.create(
                    "defender.exclusions.paths",
                    "Microsoft Defender Exclusions",
                    "Path exclusions",
                    SettingState.CONFIGURED if exclusions else SettingState.NOT_CONFIGURED,
                    exclusions,
                    "fixture",
                )
                score = calculate_posture_score([setting])
                return PostureSnapshot.create(
                    MACHINE,
                    [setting],
                    [ProviderCoverage("defender", "Collected", collected_at=timestamp)],
                    score.score,
                    score.coverage_percent,
                    score.known_weight,
                    score.applicable_weight,
                    collected_at=timestamp,
                )

            before = snapshot("2026-07-19T20:00:00+00:00", [])
            after = snapshot("2026-07-19T21:00:00+00:00", [sensitive_path])
            changes = tuple(compare_snapshots(before, after))
            result = PostureCollectionResult(after, changes, tuple(PostureAuditEntry.from_change(change) for change in changes))

            projection = project_posture_collection(workspace, result)
            evidence = workspace.evidence[projection.evidence_ids[0]]

            self.assertNotIn(sensitive_path, str(evidence.metadata))
            self.assertNotIn(sensitive_path, evidence.detail)
            self.assertTrue(evidence.metadata["new_value"]["redacted"])
            self.assertEqual(len(evidence.metadata["new_value"]["value_hash"]), 64)


if __name__ == "__main__":
    unittest.main()
