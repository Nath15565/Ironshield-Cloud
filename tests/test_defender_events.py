from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.correlation import correlate_evidence
from ironshield.defender_events import (
    DEFENDER_PROVIDER,
    DefenderOperationalEventProvider,
    protection_event_to_timeline,
)
from ironshield.evidence import (
    evidence_from_process_item,
    evidence_from_scan_finding,
    evidence_from_timeline_event,
)
from ironshield.models import BehaviorSummary, DetectionReason, ProcessItem, ProtectionControlEvent, ScanFinding
from ironshield.telemetry import BehaviorCollector, timeline_event_from_log_row
from ironshield.workspace import WorkspaceStore


FIXTURES = Path(__file__).parent / "fixtures" / "defender_operational"


class DefenderOperationalEventProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = DefenderOperationalEventProvider()

    def test_1121_asr_block_is_normalized_and_scored_conservatively(self) -> None:
        event = self._event("1121_asr_block.xml")

        self.assertEqual((event.control, event.mode, event.event_id), ("ASR", "block", 1121))
        self.assertEqual(event.severity, "Medium")
        self.assertEqual(event.risk_score, 45)
        self.assertEqual(event.rule_id, "5beb7efe-fd9a-4556-801d-275e5ffc04cc")
        self.assertIn("ASR blocked potentially obfuscated script execution from powershell.exe", event.summary)
        self.assertEqual(event.parse_warnings, [])

    def test_1122_asr_audit_stays_informational_low(self) -> None:
        event = self._event("1122_asr_audit.xml")

        self.assertEqual((event.control, event.mode, event.event_id), ("ASR", "audit", 1122))
        self.assertEqual(event.severity, "Low")
        self.assertLess(event.risk_score, 25)
        self.assertIn("Office child-process creation", event.summary)

    def test_1123_controlled_folder_access_block_preserves_process_and_target(self) -> None:
        event = self._event("1123_cfa_block.xml")

        self.assertEqual((event.control, event.mode, event.event_id), ("ControlledFolderAccess", "block", 1123))
        self.assertEqual(event.process_path, "C:\\Lab\\Apps\\unknown.exe")
        self.assertEqual(event.target, "C:\\Lab\\Documents\\quarterly-report.docx")
        self.assertEqual(event.severity, "Medium")
        self.assertIn("from modifying", event.summary)

    def test_1124_controlled_folder_access_audit_stays_low(self) -> None:
        event = self._event("1124_cfa_audit.xml")

        self.assertEqual((event.control, event.mode, event.event_id), ("ControlledFolderAccess", "audit", 1124))
        self.assertEqual(event.severity, "Low")
        self.assertIn("Controlled Folder Access audited", event.summary)

    def test_1125_network_protection_audit_normalizes_destination(self) -> None:
        event = self._event("1125_network_audit.xml")

        self.assertEqual((event.control, event.mode, event.event_id), ("NetworkProtection", "audit", 1125))
        self.assertEqual(event.target, "https://audit.example.invalid/review")
        self.assertIn("audit.example.invalid", event.summary)
        self.assertEqual(event.severity, "Low")

    def test_1126_network_protection_block_is_medium_not_malware_verdict(self) -> None:
        event = self._event("1126_network_block.xml")
        timeline = protection_event_to_timeline(event)

        self.assertEqual((event.control, event.mode, event.event_id), ("NetworkProtection", "block", 1126))
        self.assertEqual(event.severity, "Medium")
        self.assertIn("blocked.example.invalid", event.summary)
        self.assertNotIn("confirmed malware", timeline.reasons[0].detail.casefold())
        self.assertIn("not malware attribution", timeline.reasons[0].detail.casefold())

    def test_5007_configuration_change_is_highlighted_without_malware_claim(self) -> None:
        event = self._event("5007_config_changed.xml")
        timeline = protection_event_to_timeline(event)

        self.assertEqual((event.control, event.mode, event.event_id), ("DefenderConfig", "configuration", 5007))
        self.assertEqual(event.target, "PUAProtection")
        self.assertEqual(event.severity, "Low")
        self.assertLess(event.risk_score, 25)
        self.assertIn("do not establish malware activity", timeline.reasons[0].detail)

    def test_missing_fields_return_partial_event_with_warnings(self) -> None:
        event = self._event("1123_missing_fields.xml")

        self.assertEqual(event.timestamp, "")
        self.assertIsNone(event.process_path)
        self.assertIsNone(event.target)
        self.assertEqual(event.confidence, "low")
        self.assertIn("Missing event timestamp.", event.parse_warnings)
        self.assertIn("Missing process path for Defender control event.", event.parse_warnings)
        self.assertIn("Missing target or resource for Defender control event.", event.parse_warnings)

    def test_malformed_xml_never_raises_and_reports_parse_warning(self) -> None:
        result = self.provider.parse_file(FIXTURES / "malformed.xml")

        self.assertIsNone(result.event)
        self.assertTrue(any("Malformed Defender event XML" in warning for warning in result.warnings))

    def test_unknown_defender_event_id_is_ignored_safely(self) -> None:
        fixture_text = (FIXTURES / "5999_unknown.xml").read_text(encoding="utf-8")
        result = self.provider.parse_xml(fixture_text)
        generic_timeline = timeline_event_from_log_row({"Xml": fixture_text})

        self.assertIsNone(result.event)
        self.assertTrue(result.ignored)
        self.assertEqual(result.event_id, 5999)
        self.assertIsNotNone(generic_timeline)
        assert generic_timeline is not None
        self.assertEqual(generic_timeline.risk_score, 0)
        self.assertNotIn("protection_control_event", generic_timeline.metadata)

    def test_supported_incomplete_records_never_crash(self) -> None:
        for event_id in (1121, 1122, 1123, 1124, 1125, 1126, 5007):
            with self.subTest(event_id=event_id):
                result = self.provider.parse_record({"ProviderName": DEFENDER_PROVIDER, "Id": event_id})
                self.assertIsNotNone(result.event)
                assert result.event is not None
                self.assertTrue(result.event.parse_warnings)

    def test_message_only_evtx_style_record_uses_field_fallbacks(self) -> None:
        result = self.provider.parse_record(
            {
                "ProviderName": DEFENDER_PROVIDER,
                "Id": 1126,
                "TimeCreated": "2026-07-01T13:00:00Z",
                "RecordId": 8001,
                "Message": (
                    "Detection time: 2026-07-01T13:00:00Z\n"
                    "User: LAB\\Analyst\n"
                    "Destination: https://message.example.invalid/review\n"
                    "Process Name: C:\\Lab\\Apps\\client.exe"
                ),
            }
        )

        self.assertIsNotNone(result.event)
        assert result.event is not None
        self.assertEqual(result.event.process_path, "C:\\Lab\\Apps\\client.exe")
        self.assertEqual(result.event.target, "https://message.example.invalid/review")

    def test_timeline_conversion_and_live_row_adapter_preserve_normalized_evidence(self) -> None:
        fixture_text = (FIXTURES / "1121_asr_block.xml").read_text(encoding="utf-8")
        parsed = self._event("1121_asr_block.xml")
        timeline = protection_event_to_timeline(parsed)
        live_adapter_event = timeline_event_from_log_row({"Xml": fixture_text})

        self.assertEqual(timeline.category, "defender_control")
        self.assertEqual(timeline.subject, parsed.summary)
        self.assertEqual(timeline.metadata["control"], "ASR")
        self.assertIn("event_fingerprint", timeline.metadata)
        self.assertIn("defender_asr_block", {reason.code for reason in timeline.reasons})
        self.assertIsNotNone(live_adapter_event)
        assert live_adapter_event is not None
        self.assertEqual(live_adapter_event.subject, parsed.summary)

    def test_existing_live_adapter_requests_bounded_defender_operational_ids(self) -> None:
        fixture_text = (FIXTURES / "1126_network_block.xml").read_text(encoding="utf-8")
        calls: list[tuple[str, str]] = []
        collector = BehaviorCollector()

        def fake_read(log_name: str, event_ids: str):
            calls.append((log_name, event_ids))
            if log_name == "Microsoft-Windows-Windows Defender/Operational":
                return [{"Xml": fixture_text}], "Read 1 recent event(s)."
            return [], "No matching events returned."

        collector._read_event_log_rows = fake_read  # type: ignore[method-assign]
        with patch("ironshield.telemetry.os.name", "nt"):
            events, statuses = collector.collect_event_log_timeline()

        self.assertIn(
            (
                "Microsoft-Windows-Windows Defender/Operational",
                "1121,1122,1123,1124,1125,1126,5007",
            ),
            calls,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].category, "defender_control")
        self.assertEqual(statuses["event_log_defender_controls"], "Read 1 recent event(s).")

    def test_model_round_trip_preserves_raw_reference_and_warnings(self) -> None:
        event = self._event("1123_missing_fields.xml")
        reloaded = ProtectionControlEvent.from_dict(event.to_dict())

        self.assertEqual(reloaded.event_id, 1123)
        self.assertEqual(reloaded.raw_event_reference["event_record_id"], "7098")
        self.assertEqual(reloaded.parse_warnings, event.parse_warnings)

    def test_block_event_correlates_by_exact_process_and_target_paths(self) -> None:
        event = self._event("1123_cfa_block.xml")
        event_evidence = evidence_from_timeline_event(protection_event_to_timeline(event), "run-1")
        process_evidence = evidence_from_process_item(
            ProcessItem(42, "unknown.exe", event.process_path, 0, "Clean"),
            "run-1",
        )
        file_evidence = evidence_from_scan_finding(
            ScanFinding(
                path=event.target or "",
                display_path=event.target or "",
                sha256="a" * 64,
                size=10,
                file_type="document",
                risk_score=0,
                risk_level="Clean",
                reasons=[DetectionReason("fixture", "Fixture", "Sanitized fixture", 0)],
                scanned_at=event.timestamp,
            ),
            "run-1",
        )

        relationships = {
            link.relationship for link in correlate_evidence([event_evidence, process_evidence, file_evidence])
        }

        self.assertIn("defender_process_path", relationships)
        self.assertIn("defender_target_path", relationships)

    def test_workspace_triages_blocks_but_not_audit_or_configuration_alone(self) -> None:
        block = self._event("1121_asr_block.xml")
        audit = self._event("1122_asr_audit.xml")
        config = self._event("5007_config_changed.xml")
        timeline = [protection_event_to_timeline(event) for event in (block, audit, config)]
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            records = store.ingest_behavior(
                BehaviorSummary(timeline_events=timeline, protection_events=[block, audit, config])
            )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].kind, "Protection")
        self.assertIn("ASR blocked", records[0].subject)

    def test_fixture_corpus_contains_no_real_user_path_or_secret_markers(self) -> None:
        combined = "\n".join(path.read_text(encoding="utf-8") for path in FIXTURES.glob("*.xml"))

        self.assertNotRegex(combined, r"(?i)[\\/]users[\\/]")
        self.assertNotIn("Bearer ", combined)
        self.assertNotIn("api_key", combined.casefold())
        self.assertIn("example.invalid", combined)

    def _event(self, fixture_name: str) -> ProtectionControlEvent:
        result = self.provider.parse_file(FIXTURES / fixture_name)
        self.assertIsNotNone(result.event, result.warnings)
        assert result.event is not None
        return result.event


if __name__ == "__main__":
    unittest.main()
