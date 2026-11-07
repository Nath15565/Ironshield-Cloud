from __future__ import annotations

import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ironshield.cache import ScanCache
from ironshield.office_relationships import HYPERLINK_TYPES, PACKAGE_NS, inspect_relationships
from ironshield.scanner import ArchiveLimits, MalwareRiskScanner, ScannerConfig
from ironshield.static_rules import analyze_static_rules


TYPE_BASE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def relationship(kind="hyperlink", target="https://example.invalid/help", mode="External"):
    return f'<Relationship Id="r1" Type="{TYPE_BASE}{kind}" Target="{target}" TargetMode="{mode}"/>'


def relationships(*items):
    return f'<Relationships xmlns="{PACKAGE_NS}">' + "".join(items) + '</Relationships>'


def document(parts):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    return stream.getvalue()


def analyze(xml):
    return analyze_static_rules(document({"word/_rels/document.xml.rels": xml}), "sample.docx").reasons


class OfficeRelationshipTests(unittest.TestCase):
    def test_web_and_mail_links_are_context_not_external_content_warning(self):
        reasons = analyze(relationships(relationship(), relationship(target="mailto:person@example.invalid")))
        self.assertEqual([(r.code, r.score) for r in reasons], [("office_hyperlink", 0)])
        self.assertIn("2 external", reasons[0].detail)
        self.assertNotIn("person@", reasons[0].detail)

    def test_hyperlink_does_not_relabel_internal_targets_as_external(self):
        xml = relationships(relationship("attachedTemplate", "template.dotm", "Internal"), relationship())
        self.assertEqual([r.code for r in analyze(xml)], ["office_hyperlink"])

    def test_template_and_other_external_content_keep_warning(self):
        for kind in ("attachedTemplate", "oleObject", "image", "externalLinkPath", "unknown"):
            with self.subTest(kind=kind):
                reasons = analyze(relationships(relationship(kind)))
                self.assertEqual([(r.code, r.score) for r in reasons], [("office_external_relationship", 28)])

    def test_mixed_relationships_preserve_both_context_and_warning(self):
        reasons = analyze(relationships(relationship(), relationship("attachedTemplate")))
        self.assertEqual({r.code: r.score for r in reasons}, {"office_hyperlink": 0, "office_external_relationship": 28})

    def test_unusual_hyperlink_targets_keep_warning(self):
        for target in ("file:///C:/file.txt", "\\\\server\\share\\file.txt", "ms-msdt:/example",
                       "javascript:example", "https://example.invalid/download.EXE?token=secret",
                       "https://example.invalid/download%2Eps1", "https://user:secret@example.invalid/",
                       "https://example.invalid:bad/", "https://", "relative/file", "https://example.invalid/a\\b"):
            with self.subTest(target=target):
                reasons = analyze(relationships(relationship(target=target)))
                self.assertEqual([(r.code, r.score) for r in reasons], [("office_external_relationship", 28)])
                self.assertNotIn("secret", reasons[0].detail)

    def test_both_hyperlink_namespaces_are_recognized_exactly(self):
        for kind in HYPERLINK_TYPES:
            xml = relationships(f'<Relationship Type="{kind}" Target="https://example.invalid/" TargetMode="External"/>')
            self.assertEqual([r.code for r in analyze(xml)], ["office_hyperlink"])
        xml = relationships('<Relationship Type="https://unrelated.invalid/hyperlink" Target="https://example.invalid/" TargetMode="External"/>')
        self.assertEqual([r.code for r in analyze(xml)], ["office_external_relationship"])

    def test_xml_whitespace_entities_namespaces_and_utf16_are_parsed(self):
        xml = f'''<?xml version="1.0" encoding="UTF-16"?>
<r:Relationships xmlns:r="{PACKAGE_NS}">
<r:Relationship TargetMode = 'External' Target = 'https://example.invalid/?a=1&amp;b=2'
 Type = '{TYPE_BASE}attachedTemplate'/></r:Relationships>'''
        reasons = analyze(xml.encode("utf-16"))
        self.assertEqual([(r.code, r.score) for r in reasons], [("office_external_relationship", 28)])

    def test_comments_and_internal_relations_do_not_create_evidence(self):
        xml = relationships('<!-- ' + relationship("attachedTemplate") + ' -->', relationship(mode="Internal"))
        self.assertEqual(analyze(xml), [])

    def test_missing_type_stays_reviewable(self):
        xml = relationships('<Relationship TargetMode="External" Target="https://example.invalid/template.dotm"/>')
        self.assertEqual([r.code for r in analyze(xml)], ["office_external_relationship"])

    def test_malformed_relationship_part_keeps_earlier_external_evidence(self):
        xml = relationships(relationship("attachedTemplate"))[:-6]
        codes = {r.code for r in analyze(xml)}
        self.assertIn("office_external_relationship", codes)
        self.assertIn("archive_unreadable", codes)

    def test_dtd_entities_and_deep_nesting_are_rejected_including_utf16(self):
        xml = '<!DOCTYPE Relationships [<!ENTITY x "https://example.invalid/">]>' + relationships()
        for data in (xml, xml.encode("utf-16"), '<!DOCTYPE Relationships SYSTEM "file:///not-read">' + relationships(),
                     relationships('<Relationship><Nested/></Relationship>'), '<other/>',
                     '<?xml version="1.0" encoding="UNKNOWN-ENCODING"?>' + relationships(),
                     relationships('<Relationship TargetMode="External"/>')):
            with self.subTest(data=str(data)[:60]):
                self.assertIn("archive_unreadable", {r.code for r in analyze(data)})

    def test_record_and_size_limits_are_explicit_gaps(self):
        with patch("ironshield.office_relationships.RELATIONSHIP_LIMIT", 1):
            reasons = analyze(relationships(relationship(), relationship("attachedTemplate")))
            self.assertIn("archive_unreadable", {r.code for r in reasons})
        with patch("ironshield.office_relationships.PART_LIMIT", 64):
            reasons = analyze(relationships(relationship()))
            self.assertEqual([(r.code, r.score) for r in reasons], [("archive_office_relationship_limit", 0)])

    def test_part_count_and_total_read_budget_stop_additional_reads(self):
        xml = relationships(relationship("attachedTemplate")).encode()
        data = document({f"word/_rels/{i}.rels": xml for i in range(3)})
        for setting, value in (("PART_COUNT_LIMIT", 1), ("TOTAL_LIMIT", len(xml))):
            with self.subTest(setting=setting), patch("ironshield.office_relationships." + setting, value):
                with zipfile.ZipFile(io.BytesIO(data)) as archive, patch.object(archive, "open", wraps=archive.open) as opening:
                    reasons = inspect_relationships(archive)
                    self.assertEqual(opening.call_count, 1)
                    self.assertIn("archive_office_relationship_limit", {r.code for r in reasons})
                    self.assertIn("office_external_relationship", {r.code for r in reasons})

    def test_failed_reads_consume_budget_and_remain_partial(self):
        data = document({f"word/_rels/{i}.rels": relationships(relationship()) for i in range(3)})
        with patch("ironshield.office_relationships.TOTAL_LIMIT", 1024):
            with zipfile.ZipFile(io.BytesIO(data)) as archive, patch.object(archive, "open", side_effect=zipfile.BadZipFile("CRC")) as opening:
                reasons = inspect_relationships(archive)
                self.assertEqual(opening.call_count, 1)
                self.assertEqual({r.code for r in reasons}, {"archive_unreadable", "archive_office_relationship_limit"})

    def test_scanner_preserves_macros_strong_commands_and_partial_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, use_signature_check=False, suspicious_path_markers=()),
                                         cache=ScanCache(Path(directory) / "cache.json"))
            parts = {"word/_rels/document.xml.rels": relationships(relationship()),
                     "word/vbaProject.bin": b"Sub AutoOpen()\nShell powershell.exe\nEnd Sub",
                     "word/command.txt": b"mshta.exe https://example.invalid/test"}
            finding = scanner.scan_bytes(document(parts), "sample.docm", "sample.docm")
            self.assertTrue(finding.is_suspicious)
            self.assertIn("office_macro_container", {r.code for r in finding.reasons})
            self.assertIn("living_off_land_chain", {r.code for c in finding.children for r in c.reasons})
            limited = scanner.scan_bytes(document({"word/_rels/document.xml.rels": '<broken'}), "broken.docx", "broken.docx")
            self.assertEqual(limited.inspection_status, "partial")
            self.assertEqual(limited.verdict, "Inspection limited")

    def test_large_office_file_inspects_container_beyond_static_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, use_signature_check=False,
                suspicious_path_markers=()), cache=ScanCache(Path(directory) / "cache.json"))
            path = Path(directory) / "large.docm"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
                archive.writestr("word/filler-a.bin", b"A" * (3 * 1024 * 1024))
                archive.writestr("word/filler-b.bin", b"A" * (3 * 1024 * 1024))
                archive.writestr("word/_rels/document.xml.rels", relationships(relationship("attachedTemplate")))
                archive.writestr("word/vbaProject.bin", b"benign synthetic marker")
            self.assertGreater(path.stat().st_size, scanner.config.max_static_analysis_bytes)
            for finding in (scanner.scan_file(path, use_cache=False),
                            scanner.scan_bytes(path.read_bytes(), path.name, path.name)):
                with self.subTest(source=finding.source):
                    codes = [reason.code for reason in finding.reasons]
                    self.assertIn("office_external_relationship", codes)
                    self.assertIn("office_macro_container", codes)
                    self.assertEqual(codes.count("office_external_relationship"), 1)
                    self.assertEqual(codes.count("office_macro_container"), 1)
                    self.assertNotIn("archive_entry_size_limit", codes)

    def test_large_zip_content_detection_and_clean_control(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, use_signature_check=False,
                max_static_analysis_bytes=1024, suspicious_path_markers=()),
                cache=ScanCache(Path(directory) / "cache.json"))
            filler = b"A" * 1025
            for parts, expected in (
                ({"filler.bin": filler, "word/_rels/document.xml.rels": relationships(relationship("attachedTemplate"))}, True),
                ({"filler.bin": filler, "word/document.xml": "<document/>"}, False),
            ):
                with self.subTest(expected=expected):
                    data = io.BytesIO()
                    with zipfile.ZipFile(data, "w", zipfile.ZIP_STORED) as archive:
                        for name, content in parts.items():
                            archive.writestr(name, content)
                    finding = scanner.scan_bytes(data.getvalue(), "package.zip", "package.zip")
                    codes = {reason.code for reason in finding.reasons}
                    self.assertEqual("office_external_relationship" in codes, expected)
                    self.assertNotIn("office_macro_container", codes)

    def test_office_over_archive_budget_is_explicitly_limited(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = MalwareRiskScanner(ScannerConfig(cache_enabled=False, use_signature_check=False,
                max_static_analysis_bytes=256, archive_limits=ArchiveLimits(max_extracted_size=1024),
                suspicious_path_markers=()), cache=ScanCache(Path(directory) / "cache.json"))
            data = document({"word/filler.bin": b"A" * 1025,
                             "word/_rels/document.xml.rels": relationships(relationship("attachedTemplate"))})
            finding = scanner.scan_bytes(data, "limited.docm", "limited.docm")
            self.assertIn("archive_extracted_size_limit", {reason.code for reason in finding.reasons})
            self.assertEqual(finding.inspection_status, "partial")


if __name__ == "__main__":
    unittest.main()
