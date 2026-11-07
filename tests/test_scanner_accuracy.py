from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ironshield.cache import SCAN_CACHE_VERSION, ScanCache
from ironshield.evaluation import evaluate_manifest, fixture_bytes
from ironshield.models import ScanFinding
from ironshield.quality import build_clean_corpus_report
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.reports import _html_findings_table, _markdown_findings
from ironshield.signature import SignatureInfo
from unittest.mock import Mock


class ScannerAccuracyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scanner(self, **options):
        return MalwareRiskScanner(ScannerConfig(use_signature_check=False, cache_enabled=False,
                                               suspicious_path_markers=(), **options),
                                  cache=ScanCache(self.root / "cache.json"))

    def test_benign_script_evidence_retained_without_double_scoring(self):
        for suffix in (".ps1", ".psm1", ".bat", ".cmd", ".vbs"):
            finding = self.scanner().scan_bytes(b"echo hello", "hello" + suffix, "hello" + suffix)
            self.assertEqual(finding.raw_score, 34)
            self.assertEqual(finding.risk_score, 18)
            self.assertEqual({r.code for r in finding.reasons}, {"script_file", "suspicious_extension"})
            self.assertEqual(finding.score_adjustments[0].delta, -16)
            self.assertFalse(finding.is_suspicious)

    def test_missing_file_is_unreadable_not_clean_and_corpus_fails(self):
        missing = self.root / "missing.exe"
        finding = self.scanner().scan_file(missing)
        self.assertEqual(finding.risk_level, "Unknown")
        self.assertEqual(finding.verdict, "Could not inspect")
        report = build_clean_corpus_report([missing], self.scanner())
        self.assertFalse(report.passed)
        self.assertEqual(len(report.incomplete), 1)

    def test_reports_show_and_escape_inspection_gaps(self):
        finding = self.scanner().scan_file(self.root / "missing<file>.exe")
        html = _html_findings_table([finding])
        markdown = "\n".join(_markdown_findings([finding]))
        self.assertIn("Could not inspect", html)
        self.assertIn("Inspection limits", markdown)
        self.assertNotIn("missing<file>", html)

    def test_signature_failure_is_a_gap_not_an_invalid_signature(self):
        from test_static_analysis import build_pe
        path = self.root / "utility.exe"
        path.write_bytes(build_pe())
        checker = Mock()
        checker.check.return_value = SignatureInfo(None, "Signature check failed", error="unavailable")
        scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, suspicious_path_markers=()),
                                    cache=ScanCache(self.root / "cache.json"), signature_checker=checker)
        finding = scanner.scan_file(path)
        self.assertEqual(finding.inspection_status, "partial")
        self.assertNotIn("invalid_signature", {reason.code for reason in finding.reasons})

    def test_empty_corpus_cannot_pass(self):
        self.assertFalse(build_clean_corpus_report([self.root], self.scanner()).passed)

    def test_partial_prefix_is_not_a_clean_bill_of_health_and_survives_serialization(self):
        finding = self.scanner(max_static_analysis_bytes=8).scan_bytes(b"plain document content", "note.txt", "note.txt")
        self.assertEqual(finding.inspection_status, "partial")
        self.assertEqual(finding.verdict, "Inspection limited")
        restored = ScanFinding.from_dict(finding.to_dict())
        self.assertEqual(restored.inspection_limits, finding.inspection_limits)
        self.assertEqual(restored.inspection_status, "partial")

    def test_nested_unsupported_archive_keeps_gap_without_inventing_suspicious_content(self):
        data = fixture_bytes({"entries": [{"name": "inner.7z", "text": "unsupported"}]})
        finding = self.scanner().scan_bytes(data, "outer.zip", "outer.zip")
        self.assertEqual(len(finding.children), 1)
        self.assertEqual(finding.inspection_status, "partial")
        self.assertFalse(finding.is_suspicious)
        self.assertNotIn("archive_contents", {r.code for r in finding.reasons})

    def test_archive_of_ordinary_scripts_is_not_suspicious(self):
        data = fixture_bytes({"entries": [{"name": "hello.ps1", "text": "Write-Host hello"}]})
        finding = self.scanner().scan_bytes(data, "scripts.zip", "scripts.zip")
        self.assertFalse(finding.is_suspicious)
        self.assertEqual(finding.inspection_status, "completed")

    def test_nested_encrypted_entry_marks_parent_partial(self):
        data = bytearray(fixture_bytes({"entries": [{"name": "secret.txt", "text": "ordinary text"}]}))
        # Set encrypted bits in both headers; bytes remain harmless and are never decrypted.
        data[6] |= 1
        central = data.index(b"PK\x01\x02")
        data[central + 8] |= 1
        outer = fixture_bytes({"entries": [{"name": "inner.zip", "hex": data.hex()}]})
        finding = self.scanner().scan_bytes(outer, "outer.zip", "outer.zip")
        self.assertEqual(finding.inspection_status, "partial")
        self.assertTrue(any("encrypted" in limit for limit in finding.inspection_limits))

    def test_clean_corpus_reports_actual_subthreshold_max(self):
        path = self.root / "hello.ps1"
        path.write_text("Write-Host hello", encoding="utf-8")
        report = build_clean_corpus_report([path], self.scanner())
        self.assertTrue(report.passed)
        self.assertEqual(report.max_score, 18)

    def test_old_cache_version_is_discarded(self):
        path = self.root / "cache.json"
        path.write_text(json.dumps({"version": SCAN_CACHE_VERSION - 1, "records": {"old": {}}}), encoding="utf-8")
        self.assertEqual(ScanCache(path).records, {})

    def test_evaluation_keeps_synthetic_patterns_separate_from_malware(self):
        manifest = Path(__file__).resolve().parents[1] / "validation/scanner-accuracy/fixtures.json"
        report = evaluate_manifest(manifest)
        self.assertEqual(report["metrics"]["benign_flagged"], 0)
        self.assertEqual(report["metrics"]["patterns_flagged"], 8)
        self.assertEqual(report["metrics"]["malicious_count"], 0)
        self.assertIsNone(report["metrics"]["malicious_recall"])
        self.assertEqual(report["metrics"]["inspection_gaps"], 3)

    def test_evaluation_rejects_changed_ground_truth_file(self):
        path = self.root / "sample.txt"
        path.write_text("changed", encoding="utf-8")
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"cases": [{"id": "one", "path": "sample.txt", "sha256": "0" * 64,
                                                  "label": "benign", "split": "reference", "provenance": "test"}]}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed"):
            evaluate_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
