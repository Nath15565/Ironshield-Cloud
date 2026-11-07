from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.quarantine import QuarantineVault
from ironshield.scanner import MalwareRiskScanner, ScannerConfig


class QuarantineTests(unittest.TestCase):
    def test_managed_audit_mode_blocks_remediation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad.ps1"
            sample.write_text("Write-Host bad\n", encoding="utf-8")
            scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False), cache=ScanCache(root / "cache.json"))
            finding = scanner.scan_file(sample)
            vault = QuarantineVault(root / "vault", remediation_enabled=False)
            with self.assertRaises(PermissionError):
                vault.quarantine(finding)
            self.assertTrue(sample.exists())

    def test_quarantine_metadata_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad.ps1"
            sample.write_text("Write-Host bad\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            finding = scanner.scan_file(sample)
            vault = QuarantineVault(root / "vault")

            record = vault.quarantine(finding)

            self.assertFalse(sample.exists())
            self.assertTrue(Path(record.quarantined_path).exists())
            self.assertEqual(record.original_path, str(sample))
            self.assertEqual(record.sha256, finding.sha256)
            self.assertTrue(record.reasons)

            restored = vault.restore(record.id)

            self.assertTrue(sample.exists())
            self.assertIsNotNone(restored.restored_at)

    def test_permanent_delete_marks_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad.cmd"
            sample.write_text("echo bad\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            finding = scanner.scan_file(sample)
            vault = QuarantineVault(root / "vault")
            record = vault.quarantine(finding)

            deleted = vault.delete_permanently(record.id)

            self.assertFalse(Path(record.quarantined_path).exists())
            self.assertIsNotNone(deleted.deleted_at)

    def test_restore_preflight_reports_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad.ps1"
            sample.write_text("Write-Host bad\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            finding = scanner.scan_file(sample)
            vault = QuarantineVault(root / "vault")
            record = vault.quarantine(finding)
            sample.write_text("new file at original path\n", encoding="utf-8")

            preflight = vault.restore_preflight(record.id)

            self.assertTrue(preflight.source_exists)
            self.assertTrue(preflight.hash_matches)
            self.assertTrue(preflight.destination_exists)
            self.assertFalse(preflight.can_restore)
            self.assertIn("Destination already exists.", preflight.issues)

    def test_restore_and_delete_reject_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad.cmd"
            sample.write_text("echo bad\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            finding = scanner.scan_file(sample)
            vault = QuarantineVault(root / "vault")
            record = vault.quarantine(finding)
            Path(record.quarantined_path).write_text("tampered\n", encoding="utf-8")

            preflight = vault.restore_preflight(record.id)

            self.assertFalse(preflight.hash_matches)
            with self.assertRaises(ValueError):
                vault.restore(record.id)
            with self.assertRaises(ValueError):
                vault.delete_permanently(record.id)


if __name__ == "__main__":
    unittest.main()
