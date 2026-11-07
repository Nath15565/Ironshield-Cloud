from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_joint_check as base
from ironshield.joint_check import refresh_joint_check, save_result, load_check, result_text, path_coverage
from ironshield.joint_review import ingest_joint_check
from ironshield.policy import PilotPolicy
from ironshield.workspace import WorkspaceStore
from ironshield.models import ScanFinding


class FollowupTests(unittest.TestCase):
    setUp = base.JointCheckTests.setUp
    run_check = base.JointCheckTests.run_check
    record = base.JointCheckTests.record

    def refresh(self, result, records=(), **kwargs):
        client = base.FakeDefender(before=base.snapshot(records))
        updated = refresh_joint_check(result, PilotPolicy(), client=client, **kwargs)
        self.assertEqual(client.calls, ["snapshot"])
        return updated

    def late_record(self, result, **kwargs):
        return self.record(result["started_at"], **kwargs)

    def test_refresh_never_scans_or_changes_original(self):
        original = self.run_check(base.FakeDefender())
        copy = deepcopy(original)
        result = self.refresh(original)
        self.assertEqual(original, copy)
        self.assertEqual(result["revision"], 1)
        self.assertEqual(result["finished_at"], original["finished_at"])
        self.assertEqual(result["ironshield"], original["ironshield"])

    def test_late_record_inside_original_window_is_correlated(self):
        original = self.run_check(base.FakeDefender())
        result = self.refresh(original, [self.late_record(original)])
        self.assertEqual(result["defender"]["status"], "detection_reported")
        self.assertEqual(len(result["defender"]["fresh_records"]), 1)

    def test_late_initial_detection_can_have_later_action(self):
        original = self.run_check(base.FakeDefender())
        r = self.late_record(original, LastThreatStatusChangeTime=datetime.now(timezone.utc).isoformat())
        self.assertEqual(len(self.refresh(original, [r])["defender"]["fresh_records"]), 1)

    def test_new_detection_after_original_window_is_history(self):
        original = self.run_check(base.FakeDefender())
        result = self.refresh(original, [self.record()])
        self.assertEqual(result["defender"]["fresh_records"], [])
        self.assertEqual(len(result["defender"]["historical_records"]), 1)

    def test_existing_history_updated_after_window_is_not_attributed(self):
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        original = self.run_check(base.FakeDefender(before=base.snapshot([old]), after=base.snapshot([old])))
        changed = dict(old, LastThreatStatusChangeTime=datetime.now(timezone.utc).isoformat(), ThreatStatusID=1)
        self.assertEqual(self.refresh(original, [changed])["defender"]["fresh_records"], [])

    def test_known_detection_can_receive_later_action_update(self):
        original = self.run_check(base.FakeDefender())
        r = self.late_record(original, ThreatStatusID=1, ActionSuccess=False)
        first = self.refresh(original, [r])
        updated = self.refresh(first, [dict(r, ThreatStatusID=3, ActionSuccess=True, LastThreatStatusChangeTime=datetime.now(timezone.utc).isoformat())])
        self.assertIn("protective action", updated["summary"])

    def test_older_provider_record_cannot_regress_known_evidence(self):
        original = self.run_check(base.FakeDefender())
        first = self.refresh(original, [self.late_record(original)])
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), ThreatStatusID=1)
        self.assertEqual(self.refresh(first, [old])["defender"]["fresh_records"], first["defender"]["fresh_records"])

    def test_dropped_record_is_preserved_and_marked_last_known(self):
        original = self.run_check(base.FakeDefender())
        first = self.refresh(original, [self.late_record(original)])
        updated = self.refresh(first)
        self.assertEqual(len(updated["defender"]["fresh_records"]), 1)
        self.assertEqual(updated["defender"]["records_missing_on_refresh"], ["test-id"])
        self.assertIn("disappearance does not prove resolution", result_text(updated))

    def test_timeout_does_not_become_completed_from_empty_history(self):
        original = self.run_check(base.FakeDefender(response={"ok": False, "status": "timeout"}))
        result = self.refresh(original)
        self.assertFalse(result["defender"]["command_completed"])
        self.assertEqual(result["defender"]["status"], "timeout")

    def test_results_unavailable_after_completed_scan_can_recover(self):
        original = self.run_check(base.FakeDefender(after={"ok": False}))
        self.assertEqual(self.refresh(original)["defender"]["status"], "no_matching_detection_reported")

    def test_failure_preserves_detection_and_exposes_staleness(self):
        original = self.run_check(base.FakeDefender())
        first = self.refresh(original, [self.late_record(original)])
        result = refresh_joint_check(first, PilotPolicy(), client=base.FakeDefender(before={"ok": False, "detail": "Denied"}))
        self.assertEqual(result["defender"]["fresh_records"], first["defender"]["fresh_records"])
        self.assertEqual(result["refresh_status"], "unavailable")
        self.assertIn("earlier evidence retained", result["summary"])

    def test_missing_target_can_still_read_remediation_evidence(self):
        original = self.run_check(base.FakeDefender())
        self.path.unlink()
        result = self.refresh(original, [self.late_record(original)])
        self.assertEqual(result["file_state"], "missing")
        self.assertEqual(result["refresh_status"], "completed")

    def test_replacement_file_is_not_covered_by_old_scan(self):
        original = self.run_check(base.FakeDefender())
        self.path.write_text("replacement")
        result = self.refresh(original)
        self.assertEqual(result["file_state"], "changed")
        self.assertIn("changed", result["summary"])

    def test_legacy_report_cannot_invent_baseline_or_file_identity(self):
        original = self.run_check(base.FakeDefender())
        original["defender"].pop("baseline_records")
        original.pop("file_identity")
        result = self.refresh(original, [self.late_record(original)])
        self.assertEqual(result["defender"]["fresh_records"], [])
        self.assertEqual(result["file_state"], "unverified")

    def test_policy_denial_prevents_provider_and_file_reads(self):
        original = self.run_check(base.FakeDefender())
        client = base.FakeDefender()
        result = refresh_joint_check(original, PilotPolicy(allowed_scan_roots=(str(self.root / "other"),)), client=client)
        self.assertEqual(client.calls, [])
        self.assertEqual(result["refresh_status"], "unavailable")

    def test_audit_policy_allows_history_refresh_without_scan(self):
        original = self.run_check(base.FakeDefender())
        client = base.FakeDefender()
        self.assertEqual(refresh_joint_check(original, PilotPolicy(mode="audit"), client=client)["refresh_status"], "completed")
        self.assertEqual(client.calls, ["snapshot"])

    def test_excluded_path_skips_defender_scan_but_keeps_static(self):
        state = base.snapshot()
        state["path_coverage"] = {"status": "excluded", "detail": "Excluded"}
        client = base.FakeDefender(before=state)
        result = self.run_check(client)
        self.assertNotIn("scan", client.calls)
        self.assertIsNotNone(result["ironshield"])
        self.assertEqual(result["defender"]["status"], "excluded")

    def test_coverage_unavailable_does_not_claim_verified(self):
        result = self.run_check(base.FakeDefender())
        self.assertIn("coverage not verified", result["summary"])
        self.assertIn("Coverage not verified", result_text(result))
        for bad in (None, {}, "bad", {"status": "clean"}):
            self.assertEqual(path_coverage({"path_coverage": bad})["status"], "not_verified")

    def test_verified_path_exclusion_is_narrow_claim(self):
        state = base.snapshot()
        state["path_coverage"] = {"status": "not_excluded", "detail": "Path not excluded; other limits apply."}
        result = self.run_check(base.FakeDefender(before=state, after=state))
        self.assertIn("Path not excluded", result_text(result))
        self.assertIn("not a guarantee", result_text(result))

    def test_exclusion_after_scan_prevents_completion_claim(self):
        state = base.snapshot()
        state["path_coverage"] = {"status": "excluded", "detail": "Excluded"}
        self.assertEqual(self.run_check(base.FakeDefender(after=state))["defender"]["status"], "excluded")

    def test_storage_keeps_original_and_each_revision(self):
        original = self.run_check(base.FakeDefender())
        path = save_result(original, self.root)
        bytes_before = path.read_bytes()
        updated = self.refresh(original)
        revision = save_result(updated, self.root)
        self.assertNotEqual(path, revision)
        self.assertEqual(path.read_bytes(), bytes_before)
        self.assertEqual(load_check(self.root, original["id"]), updated)

    def test_conflicting_writer_cannot_overwrite_revision_and_lock_releases(self):
        original = self.run_check(base.FakeDefender())
        save_result(original, self.root)
        first = self.refresh(original)
        save_result(first, self.root)
        conflicting = self.refresh(original)
        with self.assertRaises(ValueError):
            save_result(conflicting, self.root)
        self.assertEqual(load_check(self.root, original["id"]), first)
        save_result(self.refresh(first), self.root)

    def test_invalid_id_and_skipped_revision_are_rejected(self):
        original = self.run_check(base.FakeDefender())
        with self.assertRaises(ValueError):
            save_result(dict(original, id="../outside"), self.root)
        save_result(original, self.root)
        with self.assertRaises(ValueError):
            save_result(dict(original, revision=2), self.root)

    def test_review_repeated_refresh_keeps_one_detection_and_user_notes(self):
        original = self.run_check(base.FakeDefender())
        updated = self.refresh(original, [self.late_record(original)])
        workspace = WorkspaceStore(self.root / "workspace.json")
        ingest_joint_check(workspace, updated)
        record = next(iter(workspace.triage.values()))
        workspace.update_triage_status(record.id, "Benign", "My review note")
        second = self.refresh(updated, updated["defender"]["fresh_records"])
        ingest_joint_check(workspace, second)
        ingest_joint_check(workspace, updated)
        self.assertEqual(len(workspace.triage), 1)
        self.assertEqual(record.status, "Benign")
        self.assertEqual(record.notes, "My review note")
        self.assertEqual(len(record.evidence_ids), 4)
        self.assertEqual(record.risk_score, 0)
        self.assertFalse(any(run.metadata.get("health_freshness_eligible") for run in workspace.runs.values()))

    def test_new_outstanding_action_reopens_resolved_record(self):
        original = self.run_check(base.FakeDefender())
        r = self.late_record(original)
        first = self.refresh(original, [r])
        workspace = WorkspaceStore(self.root / "workspace.json")
        ingest_joint_check(workspace, first)
        record = next(iter(workspace.triage.values()))
        workspace.update_triage_status(record.id, "Resolved", "Keep this note")
        second = self.refresh(first, [dict(r, AdditionalActionsBitMask=8, LastThreatStatusChangeTime=datetime.now(timezone.utc).isoformat())])
        ingest_joint_check(workspace, second)
        self.assertEqual(record.status, "Needs Follow-up")
        self.assertEqual(record.notes, "Keep this note")

    def test_static_review_reuses_regular_scan_record(self):
        self.path = self.root / "inert.cmd"
        self.path.write_text("mshta.exe https://example.invalid/inert")
        result = self.run_check(base.FakeDefender())
        workspace = WorkspaceStore(self.root / "workspace.json")
        finding = ScanFinding.from_dict(result["ironshield"])
        workspace.upsert_triage(kind="File", stable_key=f"file:{finding.sha256}", title="existing", subject=str(self.path),
                                risk_score=finding.risk_score, risk_level=finding.risk_level, reason_summary="existing")
        ingest_joint_check(workspace, result)
        self.assertEqual(len(workspace.triage), 1)
        self.assertIn("IronShield indicators need review", next(iter(workspace.triage.values())).reason_summary)

    def test_old_history_and_coverage_gap_do_not_create_threat_rows(self):
        original = self.run_check(base.FakeDefender())
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        workspace = WorkspaceStore(self.root / "workspace.json")
        ingest_joint_check(workspace, self.refresh(original, [old]))
        self.assertEqual(len(workspace.triage), 0)
        self.assertEqual(len(workspace.evidence), 1)

    def test_refresh_does_not_make_old_static_evidence_new_for_health(self):
        self.path = self.root / "inert.cmd"
        self.path.write_text("mshta.exe https://example.invalid/inert")
        original = self.run_check(base.FakeDefender())
        result = self.refresh(original)
        workspace = WorkspaceStore(self.root / "workspace.json")
        ingest_joint_check(workspace, result)
        self.assertTrue(all(item.observed_at == original["finished_at"] for item in workspace.evidence.values()))

    def test_cli_refresh_uses_saved_id_and_never_scans(self):
        from ironshield.cli import main
        original = self.run_check(base.FakeDefender())
        save_result(original, self.root / "app")
        client = base.FakeDefender()
        with patch("ironshield.joint_check.DefenderClient", return_value=client), patch("builtins.print"):
            code = main(["refresh-check", original["id"], "--output", str(self.root / "export.json")])
        self.assertEqual(code, 0)
        self.assertEqual(client.calls, ["snapshot"])
        self.assertEqual(json.loads((self.root / "export.json").read_text())["revision"], 1)


if __name__ == "__main__":
    unittest.main()
