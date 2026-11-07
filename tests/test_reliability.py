from pathlib import Path
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from ironshield.audits import ProcessSnapshot, StartupAuditor
from ironshield.cache import ScanCache
from ironshield.cli import main
from ironshield.file_safety import locked_file, validate_output
from ironshield.locking import file_lock
from ironshield.models import ProcessItem, ScanSummary, BehaviorSummary
from ironshield.policy import PilotPolicy
from ironshield.providers import provider_statuses_from_mapping
from ironshield.quarantine import QuarantineVault
from ironshield.reports import export_json, export_html, export_markdown
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.watcher import FolderWatcher
from ironshield.workspace import WorkspaceStore
from ironshield.workspace_merge import WorkspaceConflictError
from ironshield.signature import SignatureChecker, SignatureInfo


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.environment = patch.dict(os.environ, IRONSHIELD_HOME=str(self.root / "data"))
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.sample = self.root / "sample.ps1"
        self.sample.write_text("Write-Host harmless", encoding="utf-8")
        self.scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False), cache=ScanCache(self.root / "cache.json"))
        self.vault = QuarantineVault(self.root / "vault")

    def test_replaced_file_cannot_be_quarantined_using_old_finding(self):
        finding = self.scanner.scan_file(self.sample)
        self.sample.write_text("replacement", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.vault.quarantine(finding)
        self.assertEqual(self.sample.read_text(), "replacement")

    def test_failed_initial_metadata_write_retains_original(self):
        finding = self.scanner.scan_file(self.sample)
        with patch.object(self.vault, "_write_record", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.vault.quarantine(finding)
        self.assertTrue(self.sample.exists())
        self.assertEqual(list(self.vault.files_dir.iterdir()), [])

    def test_failed_final_metadata_write_leaves_recoverable_vault_record(self):
        finding = self.scanner.scan_file(self.sample)
        write = self.vault._write_record
        def fail_final(record):
            if record.state == "active":
                raise OSError("disk full")
            write(record)
        with patch.object(self.vault, "_write_record", side_effect=fail_final):
            with self.assertRaises(OSError):
                self.vault.quarantine(finding)
        records = self.vault.list_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].state, "prepared")
        self.assertFalse(self.sample.exists())
        self.vault.restore(records[0].id)
        self.assertEqual(self.sample.read_text(), "Write-Host harmless")

    def test_forged_vault_path_cannot_restore_or_delete_external_file(self):
        record = self.vault.quarantine(self.scanner.scan_file(self.sample))
        external = self.root / "external.txt"
        external.write_text("keep me", encoding="utf-8")
        metadata = self.vault.meta_dir / (record.id + ".json")
        payload = json.loads(metadata.read_text())
        payload["quarantined_path"] = str(external)
        metadata.write_text(json.dumps(payload), encoding="utf-8")
        for operation in (self.vault.restore, self.vault.delete_permanently):
            with self.assertRaises(ValueError):
                operation(record.id)
        self.assertEqual(external.read_text(), "keep me")

    @unittest.skipUnless(os.name == "nt", "Windows stream preservation")
    def test_quarantine_restore_preserves_mark_of_web_and_other_streams(self):
        for name, content in (("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"), ("note", b"owned fixture")):
            Path(str(self.sample) + ":" + name).write_bytes(content)
        record = self.vault.quarantine(self.scanner.scan_file(self.sample))
        self.vault.restore(record.id)
        self.assertIn(b"ZoneId=3", Path(str(self.sample) + ":Zone.Identifier").read_bytes())
        self.assertEqual(Path(str(self.sample) + ":note").read_bytes(), b"owned fixture")

    def test_same_size_same_mtime_change_is_not_a_cache_hit(self):
        self.sample.write_bytes(b"A" * 30)
        first = self.scanner.scan_file(self.sample)
        stat = self.sample.stat()
        self.sample.write_bytes(b"B" * 30)
        os.utime(self.sample, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        second = self.scanner.scan_file(self.sample)
        self.assertFalse(second.cached)
        self.assertNotEqual(first.sha256, second.sha256)

    def test_signature_memo_rechecks_same_size_same_mtime_replacement(self):
        checker = SignatureChecker()
        self.sample.write_bytes(b"AAA")
        before = self.sample.stat()
        with patch.object(checker, "_check_uncached", side_effect=[SignatureInfo(True, "Valid"), SignatureInfo(False, "NotSigned")]) as check:
            self.assertTrue(checker.check(self.sample).signed)
            self.sample.write_bytes(b"BBB")
            os.utime(self.sample, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertFalse(checker.check(self.sample).signed)
            self.assertEqual(check.call_count, 2)

    @unittest.skipUnless(os.name == "nt", "Windows stable read handle")
    def test_scan_handle_blocks_writes_and_replacement(self):
        replacement = self.root / "replacement"
        replacement.write_text("other")
        with locked_file(self.sample):
            with self.assertRaises(OSError):
                self.sample.write_text("changed")
            with self.assertRaises(OSError):
                os.replace(replacement, self.sample)

    def test_identity_change_during_scan_does_not_cache_mixed_evidence(self):
        with patch("ironshield.scanner.identity", side_effect=[(1,), (2,)]):
            result = self.scanner.scan_file(self.sample)
        self.assertIsNotNone(result.error)
        self.assertFalse(self.scanner.cache.records)
        self.assertFalse(ScanCache(self.scanner.cache.path).records)

    def test_cli_refuses_output_over_input_before_scanning(self):
        original = self.sample.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), patch.object(MalwareRiskScanner, "scan_paths") as scan:
            code = main(["scan", str(self.sample), "--output", str(self.sample)])
        self.assertEqual(code, 4)
        scan.assert_not_called()
        self.assertEqual(self.sample.read_bytes(), original)

    def test_output_guard_rejects_hardlink_alias_and_internal_store(self):
        alias = self.root / "report.json"
        os.link(self.sample, alias)
        with self.assertRaises(ValueError):
            validate_output(alias, [self.sample])
        with self.assertRaises(ValueError):
            validate_output(self.root / "data/workspace.json", protected_root=self.root / "data")

    def test_concurrent_workspace_additions_both_survive(self):
        a = WorkspaceStore(self.root / "workspace.json")
        b = WorkspaceStore(a.path)
        first = a.create_case("A")
        second = b.create_case("B")
        current = WorkspaceStore(a.path)
        self.assertEqual(set(current.cases), {first.id, second.id})

    def test_concurrent_conflicting_case_edit_is_visible_and_preserves_disk(self):
        a = WorkspaceStore(self.root / "workspace.json")
        case = a.create_case("A")
        b = WorkspaceStore(a.path)
        a.cases[case.id].notes = "first reviewer"
        a.save()
        b.cases[case.id].notes = "second reviewer"
        with self.assertRaises(WorkspaceConflictError):
            b.save()
        self.assertEqual(WorkspaceStore(a.path).cases[case.id].notes, "first reviewer")

    def test_malformed_workspace_is_preserved_and_writes_blocked(self):
        path = self.root / "workspace.json"
        path.write_bytes(b'{"broken":')
        store = WorkspaceStore(path)
        self.assertTrue(store.storage_error)
        with self.assertRaises(OSError):
            store.create_case("do not overwrite history")
        self.assertEqual(path.read_bytes(), b'{"broken":')
        self.assertTrue(list(self.root.glob("*.recovery-*.bak")))

    def test_corruption_after_loading_is_not_overwritten(self):
        store = WorkspaceStore(self.root / "workspace.json")
        store.create_case("before")
        store.path.write_text("broken", encoding="utf-8")
        with self.assertRaises(OSError):
            store.create_case("after")
        self.assertEqual(store.path.read_text(), "broken")

    def test_unreadable_scan_receives_no_health_freshness_credit(self):
        summary = self.scanner.scan_paths([self.root / "missing"])
        store = WorkspaceStore(self.root / "workspace.json")
        store.ingest_scan(summary, scan_scope="folder")
        run = next(iter(store.runs.values()))
        self.assertEqual(run.status, "Limited")
        self.assertFalse(run.metadata["health_freshness_eligible"])
        self.assertEqual(run.summary["coverage"]["unreadable"], 1)

    def test_failed_process_providers_are_not_a_successful_empty_snapshot(self):
        collector = ProcessSnapshot()
        with patch.object(collector, "_collect_powershell", return_value=[]), patch.object(collector, "_collect_tasklist", return_value=[]):
            items = collector.collect()
        store = WorkspaceStore(self.root / "workspace.json")
        store.ingest_processes(items)
        self.assertEqual(next(iter(store.runs.values())).status, "Limited")

    def test_startup_permission_failure_is_retained(self):
        auditor = StartupAuditor()
        methods = ("_registry_run_items", "_startup_folder_items", "_winlogon_items", "_ifeo_debuggers", "_appinit_dlls", "_service_image_paths")
        with contextlib.ExitStack() as stack:
            for name in methods:
                stack.enter_context(patch.object(auditor, name, side_effect=PermissionError("denied")))
            items = auditor.audit()
        self.assertTrue(items.provider_statuses)
        self.assertTrue(all(item.status != "Collected" for item in items.provider_statuses))

    def test_unrecognized_or_access_denied_provider_text_is_not_success(self):
        for detail in ("Access is denied", "Acceso denegado", "permission denied", "Failed: collected zero"):
            self.assertEqual(provider_statuses_from_mapping({"test": detail})[0].status, "Limited")
        store = WorkspaceStore(self.root / "workspace.json")
        store.ingest_behavior(BehaviorSummary(provider_status={"event_log": "Access is denied"}))
        self.assertEqual(next(iter(store.runs.values())).status, "Limited")

    def test_policy_applies_to_direct_scan_and_watcher(self):
        self.scanner.policy = PilotPolicy(allowed_scan_roots=(str(self.root / "allowed"),))
        self.assertIsNotNone(self.scanner.scan_file(self.sample).error)
        watcher = FolderWatcher(self.scanner, lambda finding: None, ignored_roots=[self.root / "ignored"])
        with self.assertRaises(ValueError):
            watcher.start(self.root)
        self.assertFalse(watcher.running)

    def test_scan_deadline_applies_without_gui_or_cli_timer(self):
        self.scanner.policy = PilotPolicy(max_scan_seconds=0)
        result = self.scanner.scan_paths([self.sample])
        self.assertTrue(result.cancelled)
        self.assertIn("time limit", result.cancel_reason)

    def test_watcher_restart_does_not_clear_old_stop_or_start_second_worker(self):
        watcher = FolderWatcher(self.scanner, lambda finding: None)
        class BusyThread:
            def is_alive(self): return True
            def join(self, timeout): pass
        watcher._thread = BusyThread()
        old = watcher._stop
        with self.assertRaises(RuntimeError):
            watcher.start(self.root)
        self.assertTrue(old.is_set())
        self.assertIs(watcher._stop, old)

    def test_all_report_formats_redact_command_tokens_without_mutating_evidence(self):
        item = ProcessItem(1, "fixture", str(self.sample), 0, "Clean", command_line='fixture --token "synthetic secret"')
        for export, suffix in ((export_json, "json"), (export_html, "html"), (export_markdown, "md")):
            path = export(self.root / ("report." + suffix), processes=[item])
            self.assertNotIn("synthetic secret", path.read_text(encoding="utf-8"))
        self.assertIn("synthetic secret", item.command_line)
        raw = export_json(self.root / "raw.json", processes=[item], redact_sensitive=False)
        self.assertIn("synthetic secret", raw.read_text())

    def test_case_bundle_redacts_json_and_human_readable_copies(self):
        store = WorkspaceStore(self.root / "workspace.json")
        case = store.create_case("Test")
        case.notes = 'fixture --token "synthetic secret"'
        folder = store.export_case_bundle(case.id, target_dir=self.root / "bundle")
        for filename in ("case-bundle.json", "case-notes.md", "case-summary.html"):
            self.assertNotIn("synthetic secret", (folder / filename).read_text(encoding="utf-8"))
        self.assertIn("synthetic secret", store.cases[case.id].notes)

    def test_process_exit_releases_persistent_lock_file(self):
        path = self.root / "stale.lock"
        code = "import os,sys; from pathlib import Path; from ironshield.locking import file_lock; lock=file_lock(Path(sys.argv[1])); lock.__enter__(); os._exit(0)"
        subprocess.run([sys.executable, "-c", code, str(path)], check=True, timeout=10)
        self.assertTrue(path.exists())
        with file_lock(path, timeout=.2):
            pass

    def test_real_watcher_worker_receives_stop_signal_during_scan(self):
        entered = threading.Event()
        received = []
        def scan(path, cancel_event=None):
            received.append(cancel_event)
            entered.set()
            cancel_event.wait(3)
            return self.scanner._path_error_finding(path, "cancelled fixture")
        watcher = FolderWatcher(self.scanner, lambda value: self.fail("No finding after cancellation"), interval_seconds=.01)
        try:
            with patch.object(self.scanner, "scan_file", side_effect=scan):
                watcher.start(self.root)
                self.sample.write_text("changed harmless fixture")
                self.assertTrue(entered.wait(2))
                watcher.stop()
            self.assertTrue(received[0].is_set())
            self.assertFalse(watcher.running)
        finally:
            watcher.stop()

    def test_restore_final_journal_failure_is_reconciled_without_losing_file(self):
        record = self.vault.quarantine(self.scanner.scan_file(self.sample))
        write = self.vault._write_record
        def fail_final(value):
            if value.state == "restored":
                raise OSError("interrupted final journal write")
            write(value)
        with patch.object(self.vault, "_write_record", side_effect=fail_final):
            with self.assertRaises(OSError):
                self.vault.restore(record.id)
        recovered = self.vault.get_record(record.id)
        self.assertTrue(recovered.restored_at)
        self.assertEqual(self.sample.read_text(), "Write-Host harmless")

    @unittest.skipUnless(os.name == "nt", "Windows junction boundary")
    def test_directory_junction_is_reported_and_not_traversed(self):
        selected = self.root / "selected"
        outside = self.root / "outside"
        selected.mkdir()
        outside.mkdir()
        (outside / "untouched.txt").write_text("owned test fixture")
        link = selected / "junction"
        subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, check=True, timeout=5)
        try:
            summary = self.scanner.scan_paths([selected])
            self.assertFalse(summary.coverage_complete)
            self.assertEqual(len(summary.findings), 1)
            self.assertIn("reparse", summary.findings[0].error)
            self.assertNotIn("untouched.txt", summary.findings[0].path)
        finally:
            link.rmdir()  # Remove only this created junction, never its target contents.

    def test_two_processes_preserve_independent_workspace_additions(self):
        path = self.root / "workspace.json"
        code = "import sys; from pathlib import Path; from ironshield.workspace import WorkspaceStore; s=WorkspaceStore(Path(sys.argv[1])); [s.create_case(sys.argv[2]+str(i)) for i in range(4)]"
        processes = [subprocess.Popen([sys.executable, "-c", code, str(path), name], stdout=subprocess.PIPE, stderr=subprocess.PIPE) for name in ("A", "B")]
        try:
            for process in processes:
                output, error = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0, error.decode())
            store = WorkspaceStore(path)
            self.assertEqual({case.title for case in store.cases.values()}, {name + str(i) for name in ("A", "B") for i in range(4)})
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    unittest.main()
