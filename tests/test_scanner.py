from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.scanner import MalwareRiskScanner, ScannerConfig


class ScannerTests(unittest.TestCase):
    def test_script_file_reports_exact_reasons_and_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "invoice.ps1"
            sample.write_text("Write-Host 'hello'\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False, suspicious_path_markers=()),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(sample)

            codes = {reason.code for reason in finding.reasons}
            self.assertIn("suspicious_extension", codes)
            self.assertIn("script_file", codes)
            self.assertEqual(len(finding.sha256), 64)
            self.assertEqual(finding.raw_score, 34)
            self.assertEqual(finding.risk_score, 18)

    def test_scan_cache_reuses_unchanged_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "note.txt"
            sample.write_text("plain text\n", encoding="utf-8")
            cache = ScanCache(root / "cache.json")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=cache,
            )

            first = scanner.scan_file(sample)
            second = scanner.scan_file(sample)

            self.assertFalse(first.cached)
            self.assertTrue(second.cached)
            self.assertEqual(first.sha256, second.sha256)

    def test_high_entropy_is_explainable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "payload.bin"
            sample.write_bytes(bytes(range(256)) * 64)
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False, high_entropy_threshold=7.0),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(sample)

            self.assertIn("high_entropy", {reason.code for reason in finding.reasons})


if __name__ == "__main__":
    unittest.main()
