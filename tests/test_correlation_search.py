from __future__ import annotations

import unittest

from ironshield.correlation import correlate_evidence
from ironshield.evidence import (
    EvidenceItem,
    evidence_from_audit_item,
    evidence_from_network_connection,
    evidence_from_process_item,
    evidence_from_scan_finding,
)
from ironshield.models import AuditItem, DetectionReason, NetworkConnection, ProcessItem, ScanFinding
from ironshield.search import search_records
from ironshield.workspace import CaseRecord, TriageRecord


class CorrelationAndSearchTests(unittest.TestCase):
    def test_defender_5007_correlates_with_matching_nearby_posture_change(self) -> None:
        defender = EvidenceItem(
            id="defender-5007",
            type="Timeline",
            source_run_id=None,
            title="Defender Configuration",
            subject="Defender configuration changed",
            normalized_subject="defender configuration changed",
            observed_at="2026-07-19T20:00:00+00:00",
            metadata={"event_id": 5007, "control": "DefenderConfig", "target": "DisableRealtimeMonitoring"},
        )
        posture = EvidenceItem(
            id="posture-change",
            type="PostureChange",
            source_run_id=None,
            title="Real-time protection",
            subject="Microsoft Defender: Real-time protection",
            normalized_subject="defender.real_time_protection",
            observed_at="2026-07-19T20:05:00+00:00",
            metadata={"setting_id": "defender.real_time_protection"},
        )

        links = correlate_evidence([defender, posture])

        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].relationship, "defender_config_posture_change")
        self.assertEqual(links[0].confidence, "contextual")
        self.assertIn("not process or user attribution", links[0].explanation)

        exclusion_event = EvidenceItem(
            id="defender-exclusion",
            type="Timeline",
            source_run_id=None,
            title="Defender Configuration",
            subject="Defender configuration changed",
            normalized_subject="defender configuration changed",
            observed_at="2026-07-19T20:00:00+00:00",
            metadata={
                "event_id": 5007,
                "control": "DefenderConfig",
                "target": "SensitiveProject",
                "new_value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\SensitiveProject = 0x0",
            },
        )
        exclusion_change = EvidenceItem(
            id="posture-exclusion",
            type="PostureChange",
            source_run_id=None,
            title="Path exclusions",
            subject="Microsoft Defender Exclusions: Path exclusions",
            normalized_subject="defender.exclusions.paths",
            observed_at="2026-07-19T20:03:00+00:00",
            metadata={"setting_id": "defender.exclusions.paths"},
        )
        exclusion_links = correlate_evidence([exclusion_event, exclusion_change])
        self.assertEqual([link.relationship for link in exclusion_links], ["defender_config_posture_change"])

    def test_correlation_links_hash_path_command_endpoint_and_parent_child(self) -> None:
        reason = DetectionReason("test_reason", "Test Reason", "Synthetic reason", 35)
        file_a = evidence_from_scan_finding(_finding("C:\\Temp\\bad.exe", "a" * 64), "run-1")
        file_b = evidence_from_scan_finding(_finding("D:\\Staging\\copy.exe", "a" * 64), "run-2")
        startup = evidence_from_audit_item(
            AuditItem("Updater", "HKCU Run", '"C:\\Temp\\bad.exe" --quiet', "C:\\Temp\\bad.exe", True, 35, "Medium", [reason]),
            "run-1",
        )
        process = evidence_from_process_item(ProcessItem(20, "bad.exe", "C:\\Temp\\bad.exe", 35, "Medium", [reason]), "run-1")
        net_a = evidence_from_network_connection(NetworkConnection("TCP", "10.0.0.5", 50000, "203.0.113.10", 443, "Established"), "run-1")
        net_b = evidence_from_network_connection(NetworkConnection("TCP", "10.0.0.6", 50001, "203.0.113.10", 443, "Established"), "run-2")
        parent = evidence_from_process_item(ProcessItem(10, "WINWORD.EXE", "C:\\Office\\WINWORD.EXE", 0, "Clean"), "run-3")
        child = evidence_from_process_item(
            ProcessItem(11, "cmd.exe", "C:\\Windows\\System32\\cmd.exe", 0, "Clean", parent_pid=10, parent_name="WINWORD.EXE", parent_path="C:\\Office\\WINWORD.EXE"),
            "run-3",
        )

        parent.metadata.update(computer="lab", process_created_at="2026-07-04T00:00:00Z")
        child.metadata.update(computer="lab", parent_process_created_at="2026-07-04T00:00:00Z")
        links = correlate_evidence([file_a, file_b, startup, process, net_a, net_b, parent, child])
        relationships = {(link.relationship, link.confidence) for link in links}

        self.assertIn(("same_hash", "exact"), relationships)
        self.assertIn(("startup_command_path", "strong"), relationships)
        self.assertIn(("process_executable_path", "contextual"), relationships)
        self.assertIn(("same_endpoint", "strong"), relationships)
        self.assertIn(("process_parent_child", "strong"), relationships)

    def test_same_process_name_does_not_link_unrelated_instances(self) -> None:
        left = evidence_from_process_item(ProcessItem(1, "updater.exe", "C:\\VendorA\\updater.exe", 0, "Clean"), "run-a")
        right = evidence_from_process_item(ProcessItem(2, "updater.exe", "D:\\VendorB\\updater.exe", 0, "Clean"), "run-b")

        links = correlate_evidence([left, right])

        self.assertEqual(links, [])

    def test_search_records_matches_evidence_triage_cases_and_notes(self) -> None:
        evidence = evidence_from_scan_finding(_finding("C:\\Temp\\bad.exe", "b" * 64), "run-1")
        triage = TriageRecord(
            id="triage-1",
            kind="File",
            title="Suspicious file",
            subject="C:\\Temp\\bad.exe",
            risk_score=60,
            risk_level="High",
            notes="Needs review",
            reason_summary="Test Reason",
            sha256="b" * 64,
        )
        case = CaseRecord(id="case-1", title="Downloader case", notes="Review bad.exe endpoint")
        note = {"id": "note-1", "title": "Analyst note", "body": "BAD.EXE was seen during the health check"}

        results = search_records("bad.exe", evidence=[evidence], triage_records=[triage], cases=[case], notes=[note])
        result_types = {result.result_type for result in results}

        self.assertIn("Evidence", result_types)
        self.assertIn("Triage", result_types)
        self.assertIn("Case", result_types)
        self.assertIn("Note", result_types)
        self.assertTrue(all(result.id for result in results))
        self.assertTrue(all(result.title for result in results))


def _finding(path: str, sha256: str) -> ScanFinding:
    return ScanFinding(
        path=path,
        display_path=path,
        sha256=sha256,
        size=10,
        file_type="executable",
        risk_score=60,
        risk_level="High",
        reasons=[DetectionReason("test_reason", "Test Reason", "Synthetic reason", 35)],
        scanned_at="2026-07-04T00:00:00Z",
    )


if __name__ == "__main__":
    unittest.main()
