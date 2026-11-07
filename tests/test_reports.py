from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ironshield.cache import ScanCache
from ironshield.change_diary import ChangeCategory, ChangeDiary, ChangeDiaryItem
from ironshield.defender_events import DefenderOperationalEventProvider, protection_event_to_timeline
from ironshield.models import BehaviorFinding, BehaviorSummary, DetectionReason, NetworkConnection, TimelineEvent, risk_level
from ironshield.reports import export_html, export_json, export_markdown
from ironshield.scanner import MalwareRiskScanner, ScannerConfig
from ironshield.posture.models import MachineContext, PostureSnapshot


class ReportTests(unittest.TestCase):
    def test_reports_include_explainable_change_diary_and_escape_html(self) -> None:
        diary = ChangeDiary(
            diary_id="diary-1",
            current_session_id="session-2",
            current_assessment_id="health-2",
            current_observed_at="2026-07-31T12:00:00Z",
            baseline_session_id="session-1",
            baseline_assessment_id="health-1",
            baseline_observed_at="2026-07-30T12:00:00Z",
            comparison_limitations=("Startup comparison is deferred <safely>.",),
            items=(
                ChangeDiaryItem(
                    item_id="change-1",
                    category=ChangeCategory.WORTH_REVIEWING,
                    domain_id="security_maintenance",
                    kind="Coverage",
                    title="Update evidence <unavailable>",
                    summary="The current provider returned access denied.",
                    why_this_matters="Missing evidence can hide maintenance drift.",
                    observed_at="2026-07-31T12:00:00Z",
                    evidence_source="Validated health assessments",
                    evidence_strength="Coverage",
                    recommended_action="Run Full Check again.",
                    action_boundary="Read-only review; no Windows setting is changed.",
                    limitations=("Unknown does not mean disabled or healthy.",),
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            html_text = export_html(root / "report.html", change_diary=diary).read_text(encoding="utf-8")
            markdown_text = export_markdown(root / "report.md", change_diary=diary).read_text(encoding="utf-8")
            payload = json.loads(
                export_json(root / "report.json", change_diary=diary).read_text(encoding="utf-8")
            )

        self.assertIn("Security Change Diary", html_text)
        self.assertIn("Update evidence &lt;unavailable&gt;", html_text)
        self.assertNotIn("<unavailable>", html_text)
        self.assertIn("## Security Change Diary", markdown_text)
        self.assertIn("Why this matters", markdown_text)
        self.assertIn("Action boundary", markdown_text)
        self.assertEqual(payload["security_change_diary"]["schema"], "ironshield.change-diary.v1")
        self.assertEqual(
            payload["security_change_diary"]["items"][0]["category"],
            "Worth Reviewing",
        )

    def test_reports_include_security_posture_snapshot(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26100", "boot")
        snapshot = PostureSnapshot.create(
            machine,
            [],
            [],
            0,
            0,
            0,
            119,
            collected_at="2026-07-19T20:00:00+00:00",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            html_text = export_html(root / "report.html", posture_snapshot=snapshot).read_text(encoding="utf-8")
            markdown_text = export_markdown(root / "report.md", posture_snapshot=snapshot).read_text(encoding="utf-8")
            payload = json.loads(export_json(root / "report.json", posture_snapshot=snapshot).read_text(encoding="utf-8"))

        self.assertIn("Security Posture", html_text)
        self.assertIn("## Security Posture", markdown_text)
        self.assertEqual(payload["security_posture"]["snapshot"]["snapshot_id"], snapshot.snapshot_id)

    def test_reports_export_all_formats_and_escape_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "bad & file.ps1"
            sample.write_text("Write-Host '<x>'\n", encoding="utf-8")
            scanner = MalwareRiskScanner(
                ScannerConfig(use_signature_check=False),
                cache=ScanCache(root / "cache.json"),
            )
            summary = scanner.scan_paths([sample], recursive=False)

            html_path = root / "report.html"
            md_path = root / "report.md"
            json_path = root / "report.json"
            export_html(html_path, summary)
            export_markdown(md_path, summary)
            export_json(json_path, summary)

            html = html_path.read_text(encoding="utf-8")
            markdown = md_path.read_text(encoding="utf-8")
            payload = json.loads(json_path.read_text(encoding="utf-8"))

            self.assertIn("bad &amp; file.ps1", html)
            self.assertNotIn("bad & file.ps1</code>", html)
            self.assertIn("IronShield Security Report", markdown)
            self.assertEqual(payload["schema"], "ironshield.report.v1")
            self.assertEqual(payload["scan"]["suspicious_count"], 1)

    def test_behavior_report_block_is_additive_and_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            behavior = BehaviorSummary(
                findings=[
                    BehaviorFinding(
                        category="process|tree",
                        subject="bad|subject\n<script>",
                        risk_score=35,
                        risk_level=risk_level(35),
                        reasons=[
                            DetectionReason(
                                "office_shell_child",
                                "Office spawned shell",
                                "WINWORD.EXE spawned cmd.exe <unsafe>",
                                35,
                            )
                        ],
                    )
                ],
                network_connections=[
                    NetworkConnection(
                        protocol="TCP",
                        local_address="10.0.0.5",
                        local_port=50000,
                        remote_address="203.0.113.10",
                        remote_port=443,
                        state="Established",
                        process_name="bad|proc",
                        risk_score=60,
                        risk_level="High",
                        reasons=[DetectionReason("offline_ip_indicator", "Offline IP", "Matched local list", 60)],
                    )
                ],
                timeline_events=[
                    TimelineEvent(
                        timestamp="2026-07-04T12:00:00Z",
                        provider="Provider<X>",
                        event_id=1,
                        category="process|creation",
                        subject="WINWORD.EXE -> cmd.exe",
                        risk_score=45,
                        risk_level="Medium",
                        reasons=[DetectionReason("event_office_shell_child", "Historical Office shell", "Office -> shell", 45)],
                    )
                ],
                provider_status={"network|connections": "current snapshot <only>"},
            )

            html_path = root / "report.html"
            md_path = root / "report.md"
            json_path = root / "report.json"
            export_html(html_path, behavior=behavior)
            export_markdown(md_path, behavior=behavior)
            export_json(json_path, behavior=behavior)

            html = html_path.read_text(encoding="utf-8")
            markdown = md_path.read_text(encoding="utf-8")
            payload = json.loads(json_path.read_text(encoding="utf-8"))

            self.assertIn("REDACTED", payload["behavior"]["findings"][0]["subject"])
            self.assertEqual(payload["behavior"]["timeline_events"][0]["event_id"], 1)
            self.assertNotIn("bad|subject", html)
            self.assertIn("Provider&lt;X&gt;", html)
            self.assertNotIn("<script>", html)
            self.assertNotIn("bad\\|subject", markdown)
            self.assertIn("process\\|creation", markdown)
            self.assertIn("network\\|connections", markdown)

    def test_reports_include_grouped_defender_controls_and_limitations(self) -> None:
        fixtures = Path(__file__).parent / "fixtures" / "defender_operational"
        provider = DefenderOperationalEventProvider()
        protection_events = []
        for fixture in (
            "1121_asr_block.xml",
            "1122_asr_audit.xml",
            "1123_cfa_block.xml",
            "1126_network_block.xml",
            "5007_config_changed.xml",
        ):
            result = provider.parse_file(fixtures / fixture)
            self.assertIsNotNone(result.event, result.warnings)
            assert result.event is not None
            protection_events.append(result.event)
        behavior = BehaviorSummary(
            timeline_events=[protection_event_to_timeline(event) for event in protection_events],
            protection_events=protection_events,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            html_path = export_html(root / "report.html", behavior=behavior)
            markdown_path = export_markdown(root / "report.md", behavior=behavior)
            json_path = export_json(root / "report.json", behavior=behavior)

            html = html_path.read_text(encoding="utf-8")
            markdown = markdown_path.read_text(encoding="utf-8")
            payload = json.loads(json_path.read_text(encoding="utf-8"))

        self.assertIn("## Defender Controls", markdown)
        self.assertIn("### Attack Surface Reduction (ASR) / Medium", markdown)
        self.assertIn("### Attack Surface Reduction (ASR) / Low", markdown)
        self.assertIn("### Controlled Folder Access / Medium", markdown)
        self.assertIn("### Network Protection / Medium", markdown)
        self.assertIn("### Defender Configuration / Low", markdown)
        self.assertIn("evidence, not full attribution", markdown)
        self.assertIn("<h2>Defender Controls</h2>", html)
        self.assertIn("Defender Configuration / Low", html)
        self.assertEqual(payload["protection_events"]["event_count"], 5)
        self.assertEqual(len(payload["protection_events"]["groups"]), 5)
        self.assertIn("DefenderConfig", payload["protection_events"]["control_explanations"])
        self.assertIn("not full attribution", payload["protection_events"]["limitations"])


if __name__ == "__main__":
    unittest.main()
