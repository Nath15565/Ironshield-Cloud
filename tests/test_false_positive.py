from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.false_positive import build_false_positive_report, load_known_clean_manifest
from ironshield.scanner import MalwareRiskScanner, ScannerConfig

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from test_static_analysis import build_pe


class FalsePositiveValidationTests(unittest.TestCase):
    def test_manifest_loads_with_utf8_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "known-clean-manifest.json"
            manifest.write_text(
                "\ufeff" + json.dumps({"schema": "ironshield.known-clean-manifest.v1", "items": [{"path": "known-clean/app.exe"}]}),
                encoding="utf-8",
            )

            items = load_known_clean_manifest(manifest)

            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].path, root / "known-clean" / "app.exe")

    def test_missing_file_is_reported_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _write_manifest(root, [{"path": "known-clean/missing.exe", "expected_max_score": 10}])

            report = build_false_positive_report(manifest)

            self.assertFalse(report.passed)
            self.assertEqual(report.items[0].error, "Known-clean file is missing.")
            self.assertFalse(report.items[0].exists)

    def test_report_includes_raw_final_adjustments_reasons_and_pass_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "known-clean"
            corpus.mkdir()
            sample = corpus / "TrustedSetup.exe"
            data = build_pe(section_name=".UPX0", high_entropy=True) + (b"A" * 1024)
            sample.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            manifest = _write_manifest(
                root,
                [
                    {
                        "path": "known-clean/TrustedSetup.exe",
                        "sha256": digest,
                        "label": "Trusted setup",
                        "expected_max_score": 10,
                    }
                ],
            )
            scanner = MalwareRiskScanner(
                ScannerConfig(
                    use_signature_check=False,
                    cache_enabled=False,
                    known_clean_hashes={digest},
                    pe_overlay_min_size=128,
                    pe_overlay_ratio_threshold=0.1,
                ),
                cache=ScanCache(root / "cache.json"),
            )

            report = build_false_positive_report(manifest, scanner=scanner)
            payload = report.to_dict()

            self.assertTrue(report.passed)
            self.assertEqual(payload["schema"], "ironshield.false-positive-report.v1")
            item = payload["items"][0]
            self.assertGreaterEqual(item["raw_score"], 25)
            self.assertEqual(item["final_score"], 10)
            self.assertTrue(item["passed"])
            self.assertTrue(item["adjustments"])
            self.assertIn("pe_packer_signature", {reason["code"] for reason in item["reasons"]})

    def test_strong_known_clean_reason_fails_even_under_expected_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "known-clean" / "payload.txt"
            sample.parent.mkdir()
            sample.write_text("powershell Invoke-Expression DownloadString https://example.invalid/a", encoding="utf-8")
            digest = hashlib.sha256(sample.read_bytes()).hexdigest()
            manifest = _write_manifest(
                root,
                [{"path": "known-clean/payload.txt", "sha256": digest, "expected_max_score": 24}],
            )
            scanner = MalwareRiskScanner(
                ScannerConfig(
                    use_signature_check=False,
                    cache_enabled=False,
                    known_clean_hashes={digest},
                    suspicious_path_markers=(),
                ),
                cache=ScanCache(root / "cache.json"),
            )

            report = build_false_positive_report(manifest, scanner=scanner)

            self.assertFalse(report.passed)
            self.assertFalse(report.items[0].passed)
            self.assertEqual(report.items[0].final_score, 24)
            self.assertTrue(report.items[0].conflicts)

    def test_known_clean_archive_with_strong_child_is_not_capped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "known-clean" / "bundle.zip"
            archive.parent.mkdir()
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("payload.ps1", "powershell Invoke-Expression DownloadString https://example.invalid/a")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            manifest = _write_manifest(
                root,
                [{"path": "known-clean/bundle.zip", "sha256": digest, "expected_max_score": 100}],
            )
            scanner = MalwareRiskScanner(
                ScannerConfig(
                    use_signature_check=False,
                    cache_enabled=False,
                    known_clean_hashes={digest},
                    suspicious_path_markers=(),
                ),
                cache=ScanCache(root / "cache.json"),
            )

            report = build_false_positive_report(manifest, scanner=scanner)

            self.assertFalse(report.passed)
            self.assertNotEqual(report.items[0].final_score, 10)
            self.assertTrue(report.items[0].conflicts)


def _write_manifest(root: Path, items: list[dict]) -> Path:
    manifest = root / "known-clean-manifest.json"
    manifest.write_text(json.dumps({"schema": "ironshield.known-clean-manifest.v1", "items": items}), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    unittest.main()
