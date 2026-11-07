from __future__ import annotations

import unittest
from datetime import datetime, timezone

from ironshield.evidence import CollectionRun, EvidenceItem
from ironshield.health.service import HealthService, _health_workspace_view
from ironshield.workspace import TriageRecord


NOW = datetime(2026, 7, 31, 12, 0, tzinfo=timezone.utc)


class _HealthStorage:
    def __init__(self) -> None:
        self.records = []
        self.completed_check_records = []

    def latest(self):
        return self.records[-1] if self.records else None

    def append(self, assessment) -> bool:
        self.records.append(assessment)
        return True

    def append_completed_check(self, assessment) -> bool:
        self.records.append(assessment)
        self.completed_check_records.append(assessment)
        return True

    def daily_trend(self, **_kwargs):
        return ()


class _PostureStorage:
    def latest_snapshot(self):
        return None


class _Workspace:
    def __init__(self) -> None:
        self.runs = {}
        self.evidence = {}
        self.triage = {}
        self.display_status = "New"

    def triage_display_status(self, _record) -> str:
        return self.display_status


class HealthServiceTests(unittest.TestCase):
    def test_completed_check_uses_durable_observation_path(self) -> None:
        history = _HealthStorage()

        result = HealthService(
            history,  # type: ignore[arg-type]
            _PostureStorage(),  # type: ignore[arg-type]
            _Workspace(),
        ).reconcile(source="guided-check-final:session", now=NOW, completed_check=True)

        self.assertTrue(result.persisted)
        self.assertEqual(history.completed_check_records, [result.assessment])
        self.assertEqual(result.history_assessment, result.assessment)

    def test_workspace_view_is_detached_and_preserves_display_status(self) -> None:
        workspace = _Workspace()
        run = CollectionRun(
            id="scan-run",
            kind="scan",
            status="Completed",
            started_at=NOW.isoformat(),
            finished_at=NOW.isoformat(),
            metadata={"scan_scope": "folder"},
        )
        evidence = EvidenceItem(
            id="evidence-critical",
            type="Timeline",
            source_run_id=run.id,
            title="Critical evidence",
            subject="fixture",
            normalized_subject="fixture",
            risk_level="Critical",
            observed_at=NOW.isoformat(),
            metadata={"protection_control_event": True},
        )
        record = TriageRecord(
            id="triage-critical",
            kind="Protection",
            title="Critical evidence",
            subject="fixture",
            risk_score=90,
            risk_level="Critical",
            status="New",
            evidence_ids=[evidence.id],
            created_at=NOW.isoformat(),
        )
        workspace.runs[run.id] = run
        workspace.evidence[evidence.id] = evidence
        workspace.triage[record.id] = record
        workspace.display_status = "Reviewing"

        view = _health_workspace_view(workspace)
        workspace.display_status = "Benign"
        record.evidence_ids.append("later-evidence")
        run.metadata["scan_scope"] = "watcher"

        self.assertEqual(
            view["triage"][record.id]["status"],  # type: ignore[index]
            "Reviewing",
        )
        self.assertEqual(
            view["triage"][record.id]["evidence_ids"],  # type: ignore[index]
            (evidence.id,),
        )
        self.assertEqual(
            view["runs"][run.id]["metadata"]["scan_scope"],  # type: ignore[index]
            "folder",
        )

    def test_reconciliation_uses_event_review_overlay_for_threat_score(self) -> None:
        workspace = _Workspace()
        evidence = EvidenceItem(
            id="evidence-critical",
            type="Timeline",
            source_run_id=None,
            title="Critical evidence",
            subject="fixture",
            normalized_subject="fixture",
            risk_level="Critical",
            observed_at=NOW.isoformat(),
            metadata={"protection_control_event": True},
        )
        record = TriageRecord(
            id="triage-critical",
            kind="Protection",
            title="Critical evidence",
            subject="fixture",
            risk_score=90,
            risk_level="Critical",
            status="New",
            evidence_ids=[evidence.id],
            created_at=NOW.isoformat(),
        )
        workspace.evidence[evidence.id] = evidence
        workspace.triage[record.id] = record
        workspace.display_status = "Benign"
        history = _HealthStorage()

        result = HealthService(
            history,  # type: ignore[arg-type]
            _PostureStorage(),  # type: ignore[arg-type]
            workspace,
        ).reconcile(source="test", now=NOW)

        threat = next(
            domain
            for domain in result.assessment.domains
            if domain.domain_id == "threat_activity"
        )
        self.assertEqual(threat.score, 100)
        self.assertNotIn(49, result.assessment.applied_safety_caps)
        self.assertTrue(result.persisted)


if __name__ == "__main__":
    unittest.main()
