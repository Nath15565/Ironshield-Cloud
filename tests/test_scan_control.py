from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.scanner import MalwareRiskScanner, ScanProgress, ScannerConfig


class ScanControlTests(unittest.TestCase):
    def test_scan_reports_progress_totals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(3):
                (root / f"file-{index}.txt").write_text(f"hello {index}\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            progress_events: list[ScanProgress] = []

            summary = scanner.scan_paths([root], progress_callback=progress_events.append)

            scanning_events = [event for event in progress_events if event.phase == "scanning" and event.total]
            self.assertEqual(summary.total_count, 3)
            self.assertFalse(summary.cancelled)
            self.assertEqual(summary.scanned_count, 3)
            self.assertEqual(scanning_events[-1].current, 3)
            self.assertEqual(scanning_events[-1].total, 3)

    def test_scan_cancellation_returns_partial_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(5):
                (root / f"file-{index}.txt").write_text(f"hello {index}\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            cancel_event = threading.Event()

            def on_progress(progress: ScanProgress) -> None:
                if progress.phase == "scanning" and progress.current == 1:
                    cancel_event.set()

            summary = scanner.scan_paths([root], cancel_event=cancel_event, progress_callback=on_progress)

            self.assertTrue(summary.cancelled)
            self.assertEqual(summary.total_count, 5)
            self.assertEqual(summary.scanned_count, 1)
            self.assertEqual(len(summary.findings), 1)
            self.assertIn("cancelled", summary.cancel_reason or "")


if __name__ == "__main__":
    unittest.main()

