from __future__ import annotations

import unittest

from ironshield.evidence import (
    CollectionRun,
    EvidenceItem,
    EvidenceLink,
    UserAction,
    evidence_from_audit_item,
    evidence_from_behavior_finding,
    evidence_from_network_connection,
    evidence_from_process_item,
    evidence_from_provider_status,
    evidence_from_scan_finding,
    evidence_from_timeline_event,
    normalize_path,
)
from ironshield.models import AuditItem, BehaviorFinding, DetectionReason, NetworkConnection, ProcessItem, ScanFinding, TimelineEvent
from ironshield.providers import provider_unsupported
from ironshield.timeline import build_timeline


class EvidenceAndTimelineTests(unittest.TestCase):
    def test_evidence_helpers_cover_existing_models_and_stable_ids(self) -> None:
        reason = DetectionReason("test_reason", "Test Reason", "Synthetic reason", 35)
        finding = ScanFinding(
            path="C:\\Users\\A\\Downloads\\bad.exe",
            display_path="C:\\Users\\A\\Downloads\\bad.exe",
            sha256="a" * 64,
            size=123,
            file_type="executable",
            risk_score=60,
            risk_level="High",
            reasons=[reason],
            scanned_at="2026-07-04T00:00:02Z",
        )
        startup = AuditItem(
            "Updater",
            "HKCU Run",
            '"C:\\Users\\A\\Downloads\\bad.exe" --quiet',
            "C:\\Users\\A\\Downloads\\bad.exe",
            True,
            35,
            "Medium",
            [reason],
        )
        process = ProcessItem(20, "bad.exe", "C:\\Users\\A\\Downloads\\bad.exe", 35, "Medium", [reason], parent_pid=10)
        behavior = BehaviorFinding("process_tree", "WINWORD.EXE -> bad.exe", 35, "Medium", [reason], metadata={"pid": 20})
        network = NetworkConnection("TCP", "10.0.0.5", 50000, "203.0.113.10", 443, "Established", process_name="bad.exe", reasons=[reason])
        event = TimelineEvent("2026-07-04T00:00:03Z", "Sysmon", 1, "process_creation", "bad.exe", reasons=[reason])
        provider = provider_unsupported("event-log", "Not available in this environment")

        file_evidence = evidence_from_scan_finding(finding, "run-1")
        self.assertEqual(file_evidence.id, evidence_from_scan_finding(finding, "run-1").id)
        self.assertEqual(file_evidence.metadata["sha256"], "a" * 64)
        self.assertEqual(file_evidence.reason_codes, ["test_reason"])
        self.assertEqual(evidence_from_audit_item(startup, "run-1").metadata["extracted_paths"], [normalize_path(finding.path)])
        self.assertEqual(evidence_from_process_item(process, "run-1").metadata["normalized_executable_path"], normalize_path(finding.path))
        self.assertEqual(evidence_from_behavior_finding(behavior, "run-1").metadata["pid"], 20)
        self.assertEqual(evidence_from_network_connection(network, "run-1").metadata["endpoint"], "tcp:203.0.113.10:443")
        self.assertEqual(evidence_from_timeline_event(event, "run-1").metadata["provider"], "Sysmon")
        self.assertEqual(evidence_from_provider_status(provider, "run-1").risk_level, "Clean")

    def test_dataclass_round_trips_preserve_fields(self) -> None:
        provider = provider_unsupported("event-log", "Unsupported")
        run = CollectionRun(id="run-1", kind="health_check", provider_statuses=[provider], case_ids=["case-1"], metadata={"host": "lab"})
        evidence = EvidenceItem(
            id="ev-1",
            type="File",
            source_run_id="run-1",
            title="bad.exe",
            subject="C:\\Temp\\bad.exe",
            normalized_subject=normalize_path("C:\\Temp\\bad.exe"),
            detail="review",
            raw_reference={"path": "C:\\Temp\\bad.exe"},
            case_ids=["case-1"],
        )
        link = EvidenceLink("ev-1", "ev-2", "same_hash", "exact", "same digest")
        action = UserAction("act-1", "status_change", "evidence", "ev-1", case_id="case-1", evidence_ids=["ev-1"])

        self.assertEqual(CollectionRun.from_dict(run.to_dict()).provider_statuses[0].provider, "event-log")
        self.assertEqual(EvidenceItem.from_dict(evidence.to_dict()).raw_reference["path"], "C:\\Temp\\bad.exe")
        self.assertEqual(EvidenceLink.from_dict(link.to_dict()).confidence, "exact")
        self.assertEqual(UserAction.from_dict(action.to_dict()).case_id, "case-1")

    def test_timeline_combines_runs_evidence_actions_and_filters(self) -> None:
        provider = provider_unsupported("event-log", "Not collected")
        provider.finished_at = "2026-07-04T00:00:00Z"
        run = CollectionRun(
            id="run-1",
            kind="health_check",
            status="Completed",
            started_at="2026-07-04T00:00:00Z",
            finished_at="2026-07-04T00:00:01Z",
            provider_statuses=[provider],
            case_ids=["case-1"],
        )
        known = EvidenceItem(
            id="ev-known",
            type="File",
            source_run_id="run-1",
            title="known",
            subject="known",
            normalized_subject="known",
            observed_at="2026-07-04T00:00:02Z",
            case_ids=["case-1"],
        )
        unknown = EvidenceItem(
            id="ev-unknown",
            type="File",
            source_run_id="run-1",
            title="unknown",
            subject="unknown",
            normalized_subject="unknown",
            observed_at="not-a-time",
            case_ids=["case-1"],
        )
        other_case = EvidenceItem(
            id="ev-other",
            type="File",
            source_run_id="run-1",
            title="other",
            subject="other",
            normalized_subject="other",
            observed_at="2026-07-04T00:00:03Z",
            case_ids=["case-2"],
        )
        action = UserAction("act-1", "status_change", "evidence", "ev-known", timestamp="2026-07-04T00:00:04Z", case_id="case-1")

        entries = build_timeline([run], [unknown, known, other_case], [action], case_id="case-1")

        ids = [entry.id for entry in entries]
        self.assertIn("run:run-1", ids)
        self.assertIn("provider:run-1:event-log:Unsupported", ids)
        self.assertIn("evidence:ev-known", ids)
        self.assertIn("action:act-1", ids)
        self.assertNotIn("evidence:ev-other", ids)
        self.assertEqual(entries[-1].id, "evidence:ev-unknown")
        self.assertTrue(entries[-1].unknown_time)


if __name__ == "__main__":
    unittest.main()
