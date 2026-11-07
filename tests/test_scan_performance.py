import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.background_ingestion import prepare_collection
from ironshield.cache import ScanCache
from ironshield.correlation import correlate_evidence
from ironshield.models import BehaviorSummary, DetectionReason, ScanFinding, ScanSummary
from ironshield.usn_journal import UsnJournalProvider
from ironshield.policy import PilotPolicy
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.workspace import WorkspaceStore


def summary(path, score=50):
    finding = ScanFinding(str(path), str(path), 'a' * 64, 5, 'text', score, 'Medium',
                          [DetectionReason('fixture', 'Fixture', 'Inert test metadata', score)])
    return ScanSummary([str(path)], [finding], 1, 0, '2026-09-22T10:00:00+00:00',
                       '2026-09-22T10:00:01+00:00', 1., total_count=1)


class ScanPerformanceTests(unittest.TestCase):
    def test_bounded_workers_order_counts_and_cache_checkpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = [root / f'{i}.txt' for i in range(105)]
            for i, path in enumerate(files):
                path.write_text(f'Ordinary test document {i}.')
            cache = ScanCache(root / 'cache.json')
            scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False), cache=cache, max_workers=4)
            active = maximum = 0
            guard = threading.Lock()
            original = MalwareRiskScanner._scan_real_file
            def slow(worker, *args):
                nonlocal active, maximum
                with guard:
                    active += 1
                    maximum = max(maximum, active)
                try:
                    time.sleep(.005)
                    return original(worker, *args)
                finally:
                    with guard:
                        active -= 1
            with patch.object(MalwareRiskScanner, '_scan_real_file', slow), patch.object(cache, 'save', wraps=cache.save) as save:
                result = scanner.scan_paths(files)
            self.assertGreater(maximum, 1)
            self.assertLessEqual(maximum, 4)
            self.assertEqual(save.call_count, 3)
            self.assertEqual([f.path for f in result.findings], [str(p) for p in files])
            self.assertEqual((result.scanned_count, result.cached_count), (105, 0))
            sequential = MalwareRiskScanner(ScannerConfig(use_signature_check=False),
                                           cache=ScanCache(cache.path), max_workers=1)
            warm = sequential.scan_paths(files)
            self.assertEqual((warm.scanned_count, warm.cached_count), (0, 105))
            self.assertEqual([(f.sha256, f.risk_score, f.reason_summary) for f in result.findings],
                             [(f.sha256, f.risk_score, f.reason_summary) for f in warm.findings])
            files[0].write_text('Changed file content.')
            again = sequential.scan_paths(files)
            self.assertEqual((again.scanned_count, again.cached_count), (1, 104))

    def test_parallel_cancel_flushes_only_published_results_and_stops_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = [root / f'{i}.txt' for i in range(24)]
            for path in files:
                path.write_text('Ordinary text.')
            scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False), cache=ScanCache(root / 'cache.json'))
            cancel = threading.Event()
            result = scanner.scan_paths(files, cancel_event=cancel,
                progress_callback=lambda p: cancel.set() if p.phase == 'scanning' and p.current == 1 else None)
            self.assertTrue(result.cancelled)
            self.assertFalse(result.coverage_complete)
            self.assertEqual(len(result.findings), result.scanned_count + result.cached_count)
            self.assertEqual(result.scanned_count, 1)
            self.assertEqual(len(ScanCache(scanner.cache.path).records), 1)
            self.assertFalse(any(t.name.startswith('IronShieldScan') for t in threading.enumerate()))

    def test_duplicate_roots_and_expired_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / 'hello.txt'
            file.write_text('hello')
            scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False), cache=ScanCache(root / 'unused.json'))
            result = scanner.scan_paths([file, root, file])
            self.assertEqual(result.total_count, 1)
            scanner.policy = PilotPolicy(max_scan_seconds=0)
            result = scanner.scan_paths([file])
            self.assertTrue(result.cancelled)
            self.assertEqual(result.scanned_count, 0)

    def test_cache_write_failure_does_not_report_success_or_leave_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / 'hello.txt'
            file.write_text('hello')
            scanner = MalwareRiskScanner(cache=ScanCache(root / 'cache.json'))
            with patch.object(scanner.cache, 'save', side_effect=OSError('fixture disk unavailable')):
                with self.assertRaises(OSError):
                    scanner.scan_paths([file])
            self.assertFalse(any(t.name.startswith('IronShieldScan') for t in threading.enumerate()))

    def test_background_ingestion_preserves_concurrent_review_and_saves_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ui = WorkspaceStore(root / 'workspace.json')
            first = summary(root / 'sample.txt')
            ui.ingest_scan(first)
            record = next(iter(ui.triage.values()))
            second = summary(root / 'sample.txt', score=60)
            second.started_at = '2026-09-22T11:00:00+00:00'
            update = prepare_collection(ui.path, 'scan_complete', second, scan_scope='folder')
            record.status = 'Benign'
            record.notes = 'Keep my review'
            update.apply(ui)
            self.assertIs(ui.triage[record.id], record)
            self.assertEqual(record.status, 'Benign')
            self.assertEqual(record.notes, 'Keep my review')
            self.assertEqual(record.risk_score, 60)
            self.assertGreater(len(record.evidence_ids), 1)
            ui.save()
            reloaded = WorkspaceStore(ui.path)
            self.assertEqual(reloaded.triage[record.id].status, 'Benign')
            # Incremental ingestion retains the full relationship semantics.
            fields = lambda links: {(x.source_evidence_id, x.target_evidence_id, x.relationship, x.confidence, x.explanation) for x in links}
            self.assertEqual(fields(reloaded.links), fields(correlate_evidence(reloaded.evidence.values())))

    def test_background_publication_conflict_is_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ui = WorkspaceStore(root / 'workspace.json')
            ui.ingest_scan(summary(root / 'sample.txt'))
            update = prepare_collection(ui.path, 'scan_complete', summary(root / 'sample.txt', 60))
            record = next(iter(ui.triage.values()))
            record.risk_score = 70  # Simulate conflicting edits, rather than silently choosing one.
            before_payload = ui._payload()
            before_payload.pop('updated_at')
            before = json.dumps(before_payload, sort_keys=True)
            with self.assertRaises(ValueError):
                update.apply(ui)
            after_payload = ui._payload()
            after_payload.pop('updated_at')
            self.assertEqual(json.dumps(after_payload, sort_keys=True), before)

    def test_saved_review_after_worker_commit_is_not_reverted_by_queued_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ui = WorkspaceStore(root / 'workspace.json')
            ui.ingest_scan(summary(root / 'sample.txt'))
            record = next(iter(ui.triage.values()))
            second = summary(root / 'sample.txt', 60)
            second.started_at = '2026-09-22T12:00:00+00:00'
            update = prepare_collection(ui.path, 'scan_complete', second)
            ui.update_triage_status(record.id, 'Benign', notes='Saved while reply was queued')
            update.apply(ui)
            self.assertEqual(ui.triage[record.id].status, 'Benign')
            ui.save()
            self.assertEqual(WorkspaceStore(ui.path).triage[record.id].status, 'Benign')

    def test_batch_ingestion_persists_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / 'workspace.json')
            with patch.object(store, 'save', wraps=store.save) as save:
                with store.batch_ingestion():
                    store.ingest_scan(summary(Path(tmp) / 'one.txt'))
                    store.ingest_scan(summary(Path(tmp) / 'two.txt'))
            self.assertEqual(save.call_count, 1)

    def test_other_collection_adapters_publish_durable_records_and_checkpoints(self):
        fixture = Path(__file__).parent / 'fixtures/usn_journal/delta.json'
        delta = UsnJournalProvider(platform='fixture').parse_fixture(fixture)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [('startup_complete', ([], False)), ('process_complete', ([], False)),
                     ('behavior_complete', (BehaviorSummary(), [], False)),
                     ('watch_finding', summary(root / 'file.txt').findings[0]), ('usn_delta_result', delta)]
            for kind, payload in cases:
                with self.subTest(kind=kind):
                    ui = WorkspaceStore(root / f'{kind}.json')
                    update = prepare_collection(ui.path, kind, payload)
                    self.assertFalse(ui.runs)
                    update.apply(ui)
                    saved = WorkspaceStore(ui.path)
                    self.assertEqual(set(ui.runs), set(saved.runs))
                    self.assertEqual(set(ui.evidence), set(saved.evidence))
                    self.assertEqual(set(ui.usn_checkpoints), set(saved.usn_checkpoints))
                    self.assertTrue(ui.runs)
                    ui.save()
