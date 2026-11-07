from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from scripts.generate_release_artifacts import generate


@unittest.skipUnless(os.name == "nt" and shutil.which("powershell"), "Windows PowerShell required")
class InstallBundleIntegrityTests(unittest.TestCase):
    def _bundle(self, root: Path) -> tuple[Path, str]:
        bundle = root / "bundle"
        (bundle / "_internal").mkdir(parents=True)
        (bundle / "IronShield.exe").write_bytes(b"synthetic launcher")
        (bundle / "IronShieldCLI.exe").write_bytes(b"synthetic CLI")
        (bundle / "README.md").write_text("synthetic release", encoding="utf-8")
        (bundle / "Uninstall-IronShield.ps1").write_text("# synthetic uninstaller", encoding="utf-8")
        (bundle / "_internal" / "library.dll").write_bytes(b"synthetic companion")
        manifest, _, _ = generate(bundle)
        return bundle, hashlib.sha256(manifest.read_bytes()).hexdigest()

    def _verify(self, bundle: Path, digest: str, legacy_uninstaller_hash: str | None = None,
                signed: bool = False) -> subprocess.CompletedProcess[str]:
        helper = Path(__file__).resolve().parents[1] / "deployment" / "intune" / "Test-IronShieldBundle.ps1"
        quote = lambda value: str(value).replace("'", "''")
        function = "Assert-IronShieldSignedBundle" if signed else "Assert-IronShieldBundleFiles"
        script = (f". '{quote(helper)}'; "
                  f"{function} -Bundle '{quote(bundle)}' -ExpectedManifestSha256 '{digest}'")
        if legacy_uninstaller_hash:
            script += f" -LegacyUninstallerSha256 '{legacy_uninstaller_hash}'"
        return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                              capture_output=True, text=True, timeout=30, check=False)

    def test_valid_bundle_and_modified_companion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle, digest = self._bundle(Path(tmp))
            self.assertEqual(self._verify(bundle, digest).returncode, 0)
            unsigned = self._verify(bundle, digest, signed=True)
            self.assertNotEqual(unsigned.returncode, 0)
            self.assertIn("signature", unsigned.stderr.casefold())
            (bundle / "_internal" / "library.dll").write_bytes(b"altered companion")
            self.assertNotEqual(self._verify(bundle, digest).returncode, 0)

    def test_missing_extra_and_rewritten_manifest_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle, digest = self._bundle(Path(tmp))
            companion = bundle / "_internal" / "library.dll"
            companion.unlink()
            self.assertNotEqual(self._verify(bundle, digest).returncode, 0)
            companion.write_bytes(b"synthetic companion")
            extra = bundle / "_internal" / "extra.dll"
            extra.write_bytes(b"extra")
            self.assertNotEqual(self._verify(bundle, digest).returncode, 0)
            extra.unlink()
            (bundle / "release-manifest.json").write_text('{"schema":"ironshield.release-manifest.v1","files":[]}', encoding="utf-8")
            self.assertNotEqual(self._verify(bundle, digest).returncode, 0)

    def test_approved_manifest_still_rejects_unsafe_and_duplicate_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle, _ = self._bundle(Path(tmp))
            manifest_path = bundle / "release-manifest.json"
            original = json.loads(manifest_path.read_text(encoding="utf-8"))
            for bad_path in ("../outside.dll", "_internal\\library.dll", "_internal/library.dll:stream",
                             "IRONSHIELD.EXE"):
                with self.subTest(path=bad_path):
                    manifest = json.loads(json.dumps(original))
                    entry = dict(manifest["files"][0], path=bad_path)
                    manifest["files"].append(entry)
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                    approved_digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                    self.assertNotEqual(self._verify(bundle, approved_digest).returncode, 0)

    def test_legacy_rollback_requires_exact_uninstaller_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle, _ = self._bundle(Path(tmp))
            uninstaller = bundle / "Uninstall-IronShield.ps1"
            uninstaller.unlink()
            manifest, _, _ = generate(bundle)
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            uninstaller.write_text("# legacy installed uninstaller", encoding="utf-8")
            uninstaller_hash = hashlib.sha256(uninstaller.read_bytes()).hexdigest()
            self.assertNotEqual(self._verify(bundle, digest).returncode, 0)
            self.assertEqual(self._verify(bundle, digest, uninstaller_hash).returncode, 0)
            uninstaller.write_text("# modified uninstaller", encoding="utf-8")
            self.assertNotEqual(self._verify(bundle, digest, uninstaller_hash).returncode, 0)


if __name__ == "__main__":
    unittest.main()
