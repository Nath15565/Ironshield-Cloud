"""Inert regression witnesses: generated data is inspected, never executed."""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import multiprocessing
import os
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.cache import ScanCache
from ironshield.evidence import evidence_from_startup, evidence_from_timeline_event
from ironshield.models import AuditItem, BehaviorSummary, DetectionReason, TimelineEvent
from ironshield.pe import analyze_pe
from ironshield.redaction import redact
from ironshield.reports import export_html, export_json, export_markdown
from ironshield.scanner import ArchiveLimits, MalwareRiskScanner, ScannerConfig, ScanCancelled
from ironshield import parser_process
from ironshield.tar_budget import bounded_tar_stream, TarBudgetExceeded
from ironshield.windows_launch import trusted_executable
from ironshield.workspace import WorkspaceStore
from tests.test_static_analysis import build_pe


def blocked_worker(connection):
    connection.send_bytes(b"ready")
    connection.recv()
    time.sleep(60)


def oversized_worker(connection):
    connection.send_bytes(b"ready")
    connection.recv()
    try:
        value = bytearray(parser_process.MEMORY_LIMIT * 2)
        connection.send_bytes(b"unbounded")
    except MemoryError:
        connection.send_bytes(b"bounded")


class SecurityFixTests(unittest.TestCase):
    def scanner(self, root, **kwargs):
        return MalwareRiskScanner(ScannerConfig(use_signature_check=False, cache_enabled=False, **kwargs), cache=ScanCache(root / "cache.json"))

    def test_pe_maximum_count_rejected_before_section_parsing_and_partial(self):
        data = bytearray(build_pe())
        struct.pack_into("<H", data, 0x86, 65535)
        with patch("ironshield.pe._parse_sections", side_effect=AssertionError("must reject first")):
            result = analyze_pe(bytes(data))
        self.assertTrue(result.inspection_limits)
        with tempfile.TemporaryDirectory() as tmp:
            finding = self.scanner(Path(tmp)).scan_bytes(bytes(data), "inert.exe", "inert.exe")
        self.assertEqual(finding.inspection_status, "partial")
        self.assertIn("pe_analysis_limit", {r.code for r in finding.reasons})

    def test_overlap_diagnostics_and_entropy_work_bounded(self):
        data = bytearray(build_pe())
        data.extend(b"\0" * (5 * 1024 * 1024 - len(data)))
        struct.pack_into("<H", data, 0x86, 96)
        for index in range(96):
            at = 0x178 + index * 40
            data[at:at + 8] = b".data\0\0\0"
            struct.pack_into("<IIII", data, at + 8, 1, 0x1000, len(data) - 1, 1)
        with patch("ironshield.pe.shannon_entropy", return_value=0) as entropy:
            result = analyze_pe(bytes(data))
        self.assertLessEqual(entropy.call_count, 4)
        self.assertLessEqual(len(result.section_anomalies), 128)
        self.assertTrue(result.inspection_limits)

    def test_tar_metadata_declared_read_denied_before_allocation(self):
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            info = tarfile.TarInfo("metadata")
            info.type, info.size = kind, 1024 * 1024 * 1024
            data = gzip.compress(info.tobuf() + b"\0" * 1024)
            with tempfile.TemporaryDirectory() as tmp:
                finding = self.scanner(Path(tmp)).scan_bytes(data, "inert.tgz", "inert.tgz")
            self.assertEqual(finding.inspection_status, "partial")
            self.assertIn("archive_metadata_limit", {r.code for r in finding.reasons})

    def test_tar_expansion_meter_includes_metadata_and_all_compressions(self):
        for encode in (lambda d: d, gzip.compress, bz2.compress, lzma.compress):
            with self.assertRaises(TarBudgetExceeded):
                bounded_tar_stream(encode(b"A" * 8192), 4096, time.monotonic() + 3)
        with self.assertRaises(TarBudgetExceeded):
            bounded_tar_stream(b"", 4096, time.monotonic() - 1)

    def test_ordinary_tar_compressions_and_nonfile_count(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            info = tarfile.TarInfo("hello.txt")
            info.size = 5
            archive.addfile(info, io.BytesIO(b"hello"))
        with tempfile.TemporaryDirectory() as tmp:
            scanner = self.scanner(Path(tmp))
            for encode in (lambda d: d, gzip.compress, bz2.compress, lzma.compress):
                finding = scanner.scan_bytes(encode(stream.getvalue()), "inert.tar", "inert.tar")
                self.assertEqual(finding.inspection_status, "completed", finding.inspection_limits)
            for data in (lzma.compress(stream.getvalue()) + b"\0" * 4,
                         lzma.compress(b"") + b"\0" * 4 + lzma.compress(stream.getvalue())):
                finding = scanner.scan_bytes(data, "inert.tar.xz", "inert.tar.xz")
                self.assertEqual(finding.inspection_status, "completed", finding.inspection_limits)
            directories = io.BytesIO()
            with tarfile.open(fileobj=directories, mode="w") as archive:
                for i in range(4):
                    info = tarfile.TarInfo(f"directory{i}")
                    info.type = tarfile.DIRTYPE
                    archive.addfile(info)
            limited = self.scanner(Path(tmp), archive_limits=ArchiveLimits(max_file_count=1))
            finding = limited.scan_bytes(directories.getvalue(), "dirs.tar", "dirs.tar")
            self.assertEqual(finding.inspection_status, "partial")

    def test_nested_pe_and_old_cache_revision(self):
        import zipfile
        data = bytearray(build_pe())
        struct.pack_into("<H", data, 0x86, 65535)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("inert.exe", data)
        with tempfile.TemporaryDirectory() as tmp:
            scanner = self.scanner(Path(tmp))
            current = scanner._policy_fingerprint()
            with patch("ironshield.scanner.PARSER_REVISION", 1):
                self.assertNotEqual(current, scanner._policy_fingerprint())
            finding = scanner.scan_bytes(stream.getvalue(), "nested.zip", "nested.zip")
            self.assertEqual(finding.inspection_status, "partial")
            self.assertEqual(finding.children[0].inspection_status, "partial")

    def test_raw_aliases_removed_dict_dataclass_and_report_formats(self):
        sentinel = "ConfidentialSentinel742"
        event = TimelineEvent("2026-09-30T00:00:00Z", "PowerShell", 4104, "powershell_script", sentinel,
            detail=sentinel, metadata={"Script Block Text": sentinel, "target_command_line": sentinel, "detail": sentinel, "event_id": 4104})
        item = evidence_from_timeline_event(event)
        self.assertNotIn(sentinel.casefold(), json.dumps(redact(item).to_dict()).casefold())
        self.assertNotIn(sentinel.casefold(), json.dumps(redact(item.to_dict())).casefold())
        self.assertEqual(item.detail, sentinel)
        startup = evidence_from_startup(AuditItem(name="startup", location="Run", command=sentinel,
            resolved_path=None, exists=False, risk_score=0, risk_level="Low"))
        self.assertNotIn(sentinel.casefold(), json.dumps(redact(startup).to_dict()).casefold())
        with tempfile.TemporaryDirectory() as tmp:
            for export, suffix in ((export_json, "json"), (export_html, "html"), (export_markdown, "md")):
                path = Path(tmp) / f"report.{suffix}"
                export(path, behavior=BehaviorSummary(timeline_events=[event]))
                self.assertNotIn(sentinel, path.read_text(encoding="utf-8"))
                export(path, behavior=BehaviorSummary(timeline_events=[event]), redact_sensitive=False)
                self.assertIn(sentinel, path.read_text(encoding="utf-8"))

    def test_inbox_launch_ignores_poisoned_environment(self):
        from ironshield.operations import defender_status
        result = subprocess.CompletedProcess([], 0, '{}', '')
        with patch.dict(os.environ, {"PATH": "Z:\\unsafe", "SystemRoot": "Z:\\unsafe", "PSModulePath": "Z:\\unsafe"}), patch("ironshield.operations.subprocess.run", return_value=result) as run:
            defender_status()
        self.assertEqual(run.call_args.args[0][0], trusted_executable("powershell"))
        self.assertNotIn("unsafe", json.dumps(run.call_args.kwargs))
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_case_exports_and_protection_copies_withhold_sentinel(self):
        from ironshield.models import ProtectionControlEvent
        sentinel = "ConfidentialCaseSentinel315"
        event = TimelineEvent("2026-09-30T00:00:00Z", "PowerShell", 4104,
            "powershell_script", sentinel, detail=sentinel, risk_score=40, risk_level="Medium",
            reasons=[DetectionReason("script", "Script evidence", sentinel, 40)],
            metadata={"script_block_text": sentinel})
        protection = ProtectionControlEvent("ASR", "Blocked", 1121, event.timestamp,
            "Defender", "event", target=sentinel, message=sentinel, summary=sentinel,
            raw_event_reference={"anything": sentinel})
        self.assertNotIn(sentinel, json.dumps(redact(protection).to_dict()))
        from ironshield.defender_events import protection_event_to_timeline
        from ironshield.reports import _protection_events
        legacy = BehaviorSummary(timeline_events=[protection_event_to_timeline(protection)])
        self.assertEqual(len(_protection_events(redact(legacy))), 1)
        self.assertNotIn(sentinel, json.dumps(redact(legacy.timeline_events[0]).to_dict()))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = WorkspaceStore(root / "workspace.json")
            records = store.ingest_behavior(BehaviorSummary(timeline_events=[event]))
            self.assertTrue(records)
            case = store.create_case("Synthetic privacy case")
            store.add_triage_to_case(case.id, [records[0].id])
            folder = store.export_case_bundle(case.id, target_dir=root / "shared")
            for name in ("case-bundle.json", "case-summary.html", "case-notes.md"):
                self.assertNotIn(sentinel.casefold(), (folder / name).read_text(encoding="utf-8").casefold())
            self.assertIn(sentinel, (root / "workspace.json").read_text(encoding="utf-8"))

    def test_worker_deadline_cancellation_and_memory_enforcement(self):
        parser_process.close_workers()
        before = {p.pid for p in multiprocessing.active_children()}
        with patch("ironshield.parser_process._worker", blocked_worker):
            with self.assertRaises(parser_process.ParserLimit):
                parser_process.inspect("static", ScannerConfig(), (), seconds=.1)
        event = threading.Event()
        with patch("ironshield.parser_process._worker", blocked_worker):
            timer = threading.Timer(.7, event.set)
            timer.start()
            try:
                with self.assertRaises(ScanCancelled):
                    parser_process.inspect("static", ScannerConfig(), (), event)
            finally:
                timer.cancel()
        # Test allocation in a resource-limited trusted fixture worker. No data
        # is executed; success means the OS refuses an allocation above the cap.
        worker = None
        with patch("ironshield.parser_process._worker", oversized_worker):
            worker = parser_process._Process()
        try:
            worker.connection.send(("static", ScannerConfig(), (), 1))
            self.assertTrue(worker.connection.poll(5))
            self.assertEqual(worker.connection.recv_bytes(32), b"bounded")
        finally:
            worker.close()
        self.assertEqual({p.pid for p in multiprocessing.active_children()} - before, set())


if __name__ == "__main__":
    multiprocessing.freeze_support()
    unittest.main()
