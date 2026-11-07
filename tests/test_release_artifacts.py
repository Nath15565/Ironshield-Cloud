from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.generate_release_artifacts import generate
from scripts.validate_release_artifacts import validate


class ReleaseArtifactTests(unittest.TestCase):
    def test_manifest_sbom_and_hash_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "IronShield.exe").write_bytes(b"test executable")
            (bundle / "IronShieldCLI.exe").write_bytes(b"test cli executable")
            (bundle / "README.md").write_text("# Test\n", encoding="utf-8")
            (bundle / "Uninstall-IronShield.ps1").write_text("# Test\n", encoding="utf-8")
            generate(bundle)
            self.assertEqual(validate(bundle), [])
            (bundle / "README.md").write_text("tampered\n", encoding="utf-8")
            self.assertTrue(any("hash mismatch" in error.casefold() for error in validate(bundle)))

    def test_unlisted_bundle_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "IronShield.exe").write_bytes(b"test executable")
            (bundle / "IronShieldCLI.exe").write_bytes(b"test cli executable")
            (bundle / "README.md").write_text("# Test\n", encoding="utf-8")
            (bundle / "Uninstall-IronShield.ps1").write_text("# Test\n", encoding="utf-8")
            generate(bundle)
            (bundle / "unexpected.dll").write_bytes(b"unexpected")
            self.assertTrue(any("Unlisted file" in error for error in validate(bundle)))


if __name__ == "__main__":
    unittest.main()
