from __future__ import annotations

import json
import struct
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ironshield.correlation import correlate_evidence
from ironshield.defender_events import DefenderOperationalEventProvider, protection_event_to_timeline
from ironshield.evidence import evidence_from_timeline_event, evidence_from_usn_change
from ironshield.reports import export_html, export_json, export_markdown
from ironshield.usn_journal import (
    USN_FIXTURE_SCHEMA,
    UsnChangeRecord,
    UsnJournalCheckpoint,
    UsnJournalProvider,
    change_type_from_reasons,
    filetime_to_iso,
    normalize_volume,
    parse_usn_record_buffer,
    reason_flags_from_mask,
)
from ironshield.workspace import WorkspaceStore
import ironshield.usn_journal as usn_module


FIXTURES = Path(__file__).parent / "fixtures" / "usn_journal"
DEFENDER_FIXTURES = Path(__file__).parent / "fixtures" / "defender_operational"


class UsnJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = UsnJournalProvider(platform="fixture")

    def test_checkpoint_round_trip_preserves_integrity_fields(self) -> None:
        checkpoint = UsnJournalCheckpoint.create(
            "c:\\",
            987654321,
            1600,
            first_usn=800,
            lowest_valid_usn=900,
            max_usn=999999,
            maximum_size=4096,
            allocation_delta=1024,
        )
        reloaded = UsnJournalCheckpoint.from_dict(checkpoint.to_dict())

        self.assertEqual(reloaded.volume, "C:")
        self.assertEqual(reloaded.journal_id, 987654321)
        self.assertEqual(reloaded.next_usn, 1600)
        self.assertEqual(reloaded.minimum_readable_usn, 900)
        self.assertEqual(reloaded.id, checkpoint.id)

    def test_fixture_delta_normalizes_create_modify_rename_and_delete(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "delta.json")

        self.assertEqual(result.status, "Collected")
        self.assertIsNotNone(result.delta)
        assert result.delta is not None
        self.assertEqual(result.delta.start_usn, 1000)
        self.assertEqual(result.delta.next_usn, 1600)
        self.assertEqual(len(result.delta.records), 5)
        self.assertEqual(
            [record.change_type for record in result.delta.records],
            ["created", "modified", "renamed_from", "renamed_to", "deleted"],
        )
        self.assertEqual(result.delta.records[0].path, "C:\\Lab\\Documents\\quarterly-report.docx")
        self.assertEqual(result.delta.records[0].risk_score, 0)
        self.assertEqual(result.delta.records[0].severity, "Clean")

    def test_missing_record_fields_never_crash_and_reduce_confidence(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "missing_fields.json")

        self.assertIsNotNone(result.delta)
        assert result.delta is not None
        record = result.delta.records[0]
        self.assertEqual(record.confidence, "low")
        self.assertIn("Missing USN record timestamp.", record.parse_warnings)
        self.assertIn("Missing USN record file name.", record.parse_warnings)
        self.assertIn("Missing USN reason flags.", record.parse_warnings)

    def test_malformed_and_unknown_fixture_payloads_fail_safely(self) -> None:
        malformed = self.provider.parse_fixture(FIXTURES / "malformed.json")
        unknown = self.provider.parse_fixture_payload({"schema": "unknown", "records": []})

        self.assertEqual(malformed.status, "Failed")
        self.assertIn("Malformed USN fixture JSON", malformed.detail)
        self.assertEqual(unknown.status, "Unsupported")

    def test_fixture_detects_journal_restamp(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "journal_reset.json")

        self.assertEqual(result.status, "Reset required")
        self.assertIsNotNone(result.delta)
        assert result.delta is not None
        self.assertEqual(result.delta.records, [])
        self.assertNotEqual(result.delta.checkpoint_before.journal_id, result.delta.checkpoint_after.journal_id)  # type: ignore[union-attr]

    def test_binary_v2_buffer_parser_validates_and_normalizes_record(self) -> None:
        timestamp = datetime(2026, 7, 1, 12, 2, 5, tzinfo=timezone.utc)
        filetime = int((timestamp - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)
        buffer = _usn_buffer(
            next_usn=1200,
            usn=1050,
            filetime=filetime,
            reason_mask=0x00000102,
            file_name="quarterly-report.docx",
        )

        next_usn, records, warnings = parse_usn_record_buffer(
            buffer,
            volume="C:",
            journal_id=987654321,
            path_resolver=lambda _reference, _reason: "C:\\Lab\\Documents\\quarterly-report.docx",
        )

        self.assertEqual(next_usn, 1200)
        self.assertEqual(warnings, [])
        self.assertEqual(len(records), 1)
        record = UsnChangeRecord.from_dict(records[0])
        self.assertEqual(record.change_type, "created")
        self.assertIn("file_create", record.reason_flags)
        self.assertIn("data_extend", record.reason_flags)
        self.assertEqual(record.timestamp, "2026-07-01T12:02:05.000000Z")
        self.assertEqual(record.confidence, "high")

    def test_binary_parser_handles_short_truncated_and_unknown_version_records(self) -> None:
        short_next, short_records, short_warnings = parse_usn_record_buffer(
            b"short", volume="C:", journal_id=1
        )
        truncated = struct.pack("<qIHH", 1200, 80, 2, 0) + b"x" * 8
        _, truncated_records, truncated_warnings = parse_usn_record_buffer(
            truncated, volume="C:", journal_id=1
        )
        unknown_version = struct.pack("<qIHH", 1200, 64, 3, 0) + b"\x00" * 56
        _, unknown_records, unknown_warnings = parse_usn_record_buffer(
            unknown_version, volume="C:", journal_id=1
        )

        self.assertEqual((short_next, short_records), (0, []))
        self.assertTrue(short_warnings)
        self.assertEqual(truncated_records, [])
        self.assertIn("Truncated USN record", truncated_warnings[0])
        self.assertEqual(unknown_records, [])
        self.assertIn("unsupported USN record version", unknown_warnings[0])

    def test_reason_helpers_and_volume_validation(self) -> None:
        self.assertEqual(normalize_volume("d:\\Lab"), "D:")
        self.assertIn("rename_new_name", reason_flags_from_mask(0x00002000))
        self.assertEqual(change_type_from_reasons(["data_overwrite", "close"]), "modified")
        self.assertTrue(filetime_to_iso(1))
        with self.assertRaises(ValueError):
            normalize_volume("\\\\server\\share")

    def test_non_windows_provider_is_explicitly_unsupported(self) -> None:
        result = UsnJournalProvider(platform="posix").query_checkpoint("C:")

        self.assertEqual(result.status, "Unsupported")
        self.assertIsNone(result.checkpoint)

    def test_live_contract_rejects_journal_id_mismatch_and_retention_gap(self) -> None:
        saved = UsnJournalCheckpoint.create("C:", 1, 1000, first_usn=800, lowest_valid_usn=800)
        mismatch_api = _FakeUsnApi(UsnJournalCheckpoint.create("C:", 2, 1500, first_usn=100, lowest_valid_usn=100))
        mismatch = UsnJournalProvider(api=mismatch_api, platform="nt").read_since(saved)

        gap_api = _FakeUsnApi(UsnJournalCheckpoint.create("C:", 1, 2000, first_usn=1200, lowest_valid_usn=1200))
        gap = UsnJournalProvider(api=gap_api, platform="nt").read_since(saved)

        self.assertEqual(mismatch.status, "Reset required")
        self.assertEqual(gap.status, "Reset required")
        self.assertEqual(mismatch_api.read_calls, 0)
        self.assertEqual(gap_api.read_calls, 0)

    def test_live_contract_advances_only_to_returned_bounded_cursor(self) -> None:
        saved = UsnJournalCheckpoint.create("C:", 7, 1000, first_usn=800, lowest_valid_usn=800)
        current = UsnJournalCheckpoint.create("C:", 7, 2000, first_usn=800, lowest_valid_usn=800)
        raw_record = {
            "volume": "C:",
            "journal_id": 7,
            "usn": 1050,
            "timestamp": "2026-07-01T12:02:05Z",
            "reason_mask": 0x100,
            "file_reference_number": "0x42",
            "parent_file_reference_number": "0x10",
            "file_name": "sample.txt",
            "path": "C:\\Lab\\sample.txt",
        }
        api = _FakeUsnApi(current, records=[raw_record], returned_cursor=1300, truncated=True)

        result = UsnJournalProvider(api=api, platform="nt").read_since(saved, max_records=10)

        self.assertEqual(result.status, "Partial")
        self.assertIsNotNone(result.checkpoint)
        self.assertEqual(result.checkpoint.next_usn, 1300)  # type: ignore[union-attr]
        self.assertEqual(result.delta.next_usn, 1300)  # type: ignore[union-attr]
        self.assertTrue(result.delta.truncated)  # type: ignore[union-attr]

    def test_workspace_persists_checkpoint_and_file_change_evidence_without_triage(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "delta.json")
        assert result.delta is not None
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            store.set_usn_checkpoint(result.delta.checkpoint_before)  # type: ignore[arg-type]
            evidence = store.ingest_usn_delta(result.delta)
            reloaded = WorkspaceStore(path)
            latest_delta = reloaded.latest_usn_delta()

        self.assertEqual(len(evidence), 5)
        self.assertTrue(all(item.type == "FileChange" for item in evidence))
        self.assertEqual(reloaded.usn_checkpoint_for_volume("C:").next_usn, 1600)  # type: ignore[union-attr]
        self.assertTrue(any(item.type == "FileChange" for item in reloaded.evidence.values()))
        self.assertFalse(any(record.kind == "FileChange" for record in reloaded.triage.values()))
        self.assertTrue(any(entry.kind == "FileChange" for entry in reloaded.timeline_entries()))
        self.assertIsNotNone(latest_delta)
        assert latest_delta is not None
        self.assertEqual(len(latest_delta.records), 5)
        self.assertTrue(latest_delta.metadata["recovered_from_workspace"])

    def test_reset_delta_records_gap_without_advancing_saved_checkpoint(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "journal_reset.json")
        assert result.delta is not None
        assert result.delta.checkpoint_before is not None
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            store.set_usn_checkpoint(result.delta.checkpoint_before)
            store.ingest_usn_delta(result.delta)
            saved = store.usn_checkpoint_for_volume("C:")

        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved.journal_id, 111111111)
        self.assertEqual(saved.next_usn, 1600)
        self.assertTrue(any(run.status == "Reset required" for run in store.runs.values()))

    def test_nearby_exact_path_correlates_usn_change_with_defender_target(self) -> None:
        usn_result = self.provider.parse_fixture(FIXTURES / "delta.json")
        assert usn_result.delta is not None
        change_evidence = evidence_from_usn_change(usn_result.delta.records[0], "run-usn")
        defender_result = DefenderOperationalEventProvider().parse_file(DEFENDER_FIXTURES / "1123_cfa_block.xml")
        assert defender_result.event is not None
        defender_evidence = evidence_from_timeline_event(
            protection_event_to_timeline(defender_result.event), "run-defender"
        )

        links = correlate_evidence([change_evidence, defender_evidence])

        self.assertIn("defender_target_path_file_change", {link.relationship for link in links})
        link = next(link for link in links if link.relationship == "defender_target_path_file_change")
        self.assertIn("does not identify the process", link.explanation)
        self.assertIn("Observed within about 0 minute", link.explanation)

    def test_reports_include_file_change_journal_and_attribution_limits(self) -> None:
        result = self.provider.parse_fixture(FIXTURES / "delta.json")
        assert result.delta is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            html_path = export_html(root / "report.html", usn_delta=result.delta)
            md_path = export_markdown(root / "report.md", usn_delta=result.delta)
            json_path = export_json(root / "report.json", usn_delta=result.delta)
            html = html_path.read_text(encoding="utf-8")
            markdown = md_path.read_text(encoding="utf-8")
            payload = json.loads(json_path.read_text(encoding="utf-8"))

        self.assertIn("File Change Journal", html)
        self.assertIn("## File Change Journal", markdown)
        self.assertIn("do not identify the process or user", markdown)
        self.assertEqual(payload["file_change_journal"]["record_count"], 5)
        self.assertEqual(payload["file_change_journal"]["start_usn"], 1000)

    def test_fixture_corpus_is_sanitized(self) -> None:
        combined = "\n".join(path.read_text(encoding="utf-8") for path in FIXTURES.glob("*.json"))

        self.assertNotRegex(combined, r"(?i)[\\/]users[\\/]")
        self.assertNotIn("Bearer ", combined)
        self.assertNotIn("api_key", combined.casefold())
        self.assertIn("C:\\\\Lab", combined)

    def test_live_adapter_contains_only_query_and_read_journal_controls(self) -> None:
        source = Path(usn_module.__file__).read_text(encoding="utf-8")

        self.assertIn("FSCTL_QUERY_USN_JOURNAL", source)
        self.assertIn("FSCTL_READ_USN_JOURNAL", source)
        self.assertNotIn("FSCTL_CREATE_USN_JOURNAL", source)
        self.assertNotIn("FSCTL_DELETE_USN_JOURNAL", source)
        self.assertNotIn("GENERIC_WRITE =", source)


class _FakeUsnApi:
    def __init__(
        self,
        current: UsnJournalCheckpoint,
        *,
        records: list[dict[str, object]] | None = None,
        returned_cursor: int | None = None,
        truncated: bool = False,
    ) -> None:
        self.current = current
        self.records = records or []
        self.returned_cursor = returned_cursor if returned_cursor is not None else current.next_usn
        self.truncated = truncated
        self.read_calls = 0

    def query(self, _volume: str) -> UsnJournalCheckpoint:
        return self.current

    def read(self, _volume: str, _start_usn: int, _stop_usn: int, _journal_id: int, **_kwargs):
        self.read_calls += 1
        return list(self.records), self.returned_cursor, self.truncated, []


def _usn_buffer(*, next_usn: int, usn: int, filetime: int, reason_mask: int, file_name: str) -> bytes:
    name = file_name.encode("utf-16-le")
    record_length = (60 + len(name) + 7) & ~7
    header = struct.pack(
        "<IHHQQqqIIIIHH",
        record_length,
        2,
        0,
        0x0001000000000042,
        0x0001000000000010,
        usn,
        filetime,
        reason_mask,
        0,
        100,
        0x20,
        len(name),
        60,
    )
    return struct.pack("<q", next_usn) + header + name + b"\x00" * (record_length - 60 - len(name))


if __name__ == "__main__":
    unittest.main()
