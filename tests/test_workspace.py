from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ironshield.models import AuditItem, BehaviorSummary, DetectionReason, NetworkConnection, ProcessItem, ScanFinding, ScanSummary, TimelineEvent
from ironshield.evidence import EvidenceItem
from ironshield.workspace import WorkspaceStore


class WorkspaceTests(unittest.TestCase):
    def test_managed_retention_redacts_detail_then_removes_expired_unlinked_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            now = datetime.now(timezone.utc)
            detailed = EvidenceItem(
                id="detailed",
                type="Timeline",
                source_run_id=None,
                title="PowerShell",
                subject="event",
                normalized_subject="event",
                observed_at=(now - timedelta(days=40)).isoformat(),
                metadata={"script_block_text": "password=hunter2", "event_id": 4104},
                detail="sensitive detail",
                raw_reference={"xml": "raw"},
            )
            expired = EvidenceItem(
                id="expired",
                type="File",
                source_run_id=None,
                title="Old",
                subject="old.exe",
                normalized_subject="old.exe",
                observed_at=(now - timedelta(days=100)).isoformat(),
            )
            store.evidence = {detailed.id: detailed, expired.id: expired}
            result = store.apply_retention(30, 90)
            self.assertEqual(result, {"redacted": 1, "removed": 1})
            self.assertIn("detailed", store.evidence)
            self.assertNotIn("hunter2", str(store.evidence["detailed"].metadata))
            self.assertNotIn("expired", store.evidence)

    def test_scan_ingest_creates_triage_and_allowlist_marks_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = WorkspaceStore(root / "workspace.json")
            finding = _finding("C:\\Users\\A\\Downloads\\tool.exe", "a" * 64, 60)
            summary = _summary([finding])

            records = store.ingest_scan(summary)
            first_status = records[0].status
            store.add_allowlist_entry("hash", "a" * 64)
            allowed = store.ingest_scan(summary)

            self.assertEqual(first_status, "New")
            self.assertEqual(allowed[0].status, "Allowed")

    def test_scan_scope_metadata_is_additive_and_marks_only_broad_scans_eligible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder_store = WorkspaceStore(Path(tmp) / "folder-workspace.json")
            inspected = _finding("folder-item.txt", "1" * 64, 0)
            inspected.file_profile["inspection_recorded"] = True
            folder_store.ingest_scan(
                _summary([inspected]),
                scan_scope="folder",
            )
            folder_run = next(iter(folder_store.runs.values()))
            self.assertEqual(folder_run.metadata["scan_scope"], "folder")
            self.assertTrue(folder_run.metadata["health_freshness_eligible"])

            file_store = WorkspaceStore(Path(tmp) / "file-workspace.json")
            file_store.ingest_scan(
                _summary([_finding("single-item.txt", "2" * 64, 0)]),
                scan_scope="file",
            )
            file_run = next(iter(file_store.runs.values()))
            self.assertEqual(file_run.metadata["scan_scope"], "file")
            self.assertFalse(file_run.metadata["health_freshness_eligible"])

            watcher_store = WorkspaceStore(Path(tmp) / "watcher-workspace.json")
            watcher_records = watcher_store.ingest_scan(
                _summary([_finding("changed-script.ps1", "3" * 64, 60)]),
                scan_scope="watcher",
            )
            watcher_run = next(iter(watcher_store.runs.values()))
            self.assertEqual(watcher_run.metadata["scan_scope"], "watcher")
            self.assertFalse(watcher_run.metadata["health_freshness_eligible"])
            self.assertEqual(len(watcher_records), 1)
            self.assertEqual(watcher_records[0].status, "New")

            reloaded = WorkspaceStore(Path(tmp) / "folder-workspace.json")
            self.assertEqual(
                next(iter(reloaded.runs.values())).metadata["scan_scope"],
                "folder",
            )

    def test_triage_supports_plain_language_review_outcomes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            record = store.ingest_scan(_summary([_finding("review.ps1", "f" * 64, 42)]))[0]
            store.update_triage_status(record.id, "Benign")
            self.assertEqual(store.triage[record.id].status, "Benign")
            store.update_triage_status(record.id, "Suspicious")
            self.assertEqual(store.triage[record.id].status, "Suspicious")
            self.assertEqual(store.triage[record.id].status_history[-1]["new"], "Suspicious")
            store.update_triage_status(record.id, "Needs Follow-up")
            self.assertEqual(store.triage[record.id].status, "Needs Follow-up")
            store.update_triage_status(record.id, "Resolved")
            self.assertEqual(store.triage[record.id].status, "Resolved")

    def test_workspace_persists_cases_triage_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "workspace.json"
            store = WorkspaceStore(path)
            record = store.ingest_scan(_summary([_finding("bad.ps1", "b" * 64, 34)]))[0]
            case = store.create_case("Suspicious script")
            store.add_triage_to_case(case.id, [record.id])
            store.add_allowlist_entry("path", "C:\\KnownGood\\tool.exe", "trusted admin tool")

            reloaded = WorkspaceStore(path)

            self.assertIn(record.id, reloaded.triage)
            self.assertIn(case.id, reloaded.cases)
            self.assertEqual(reloaded.cases[case.id].triage_ids, [record.id])
            self.assertEqual(reloaded.allowlist[0].note, "trusted admin tool")

    def test_case_bundle_writes_manifest_notes_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = WorkspaceStore(root / "workspace.json")
            record = store.ingest_scan(_summary([_finding("bad.exe", "c" * 64, 75)]))[0]
            case = store.create_case("Case <One>")
            store.add_triage_to_case(case.id, [record.id])
            store.update_case_notes(case.id, "Investigate <carefully>")

            folder = store.export_case_bundle(case.id, target_dir=root / "bundle")
            payload = json.loads((folder / "case-bundle.json").read_text(encoding="utf-8"))
            manifest = json.loads((folder / "case-manifest.json").read_text(encoding="utf-8"))
            html = (folder / "case-summary.html").read_text(encoding="utf-8")

            self.assertEqual(payload["schema"], "ironshield.case-bundle.v2")
            self.assertEqual(payload["case"]["title"], "Case <One>")
            self.assertIn("evidence", payload)
            self.assertIn("timeline", payload)
            self.assertEqual(manifest["schema"], "ironshield.case-manifest.v1")
            self.assertEqual({item["name"] for item in manifest["files"]}, {"case-bundle.json", "case-notes.md", "case-summary.html"})
            self.assertTrue((folder / "case-notes.md").exists())
            self.assertIn("Case &lt;One&gt;", html)
            self.assertNotIn("<carefully>", html)

    def test_case_bundle_exports_only_reviews_linked_to_case_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = WorkspaceStore(root / "workspace.json")
            linked = store.ingest_scan(_summary([_finding("linked.ps1", "a" * 64, 40)]))[0]
            unrelated = store.ingest_scan(_summary([_finding("unrelated.ps1", "b" * 64, 40)]))[0]
            store.evidence[linked.evidence_ids[0]].metadata.update(
                event_fingerprint="linked-fingerprint", timeline_hidden=True)
            store.set_event_review_status("linked-review", "Reviewed", linked.evidence_ids[0], notes="linked case note")
            store.set_event_review_status("linked-fingerprint", "Reviewed", notes="fingerprint review note")
            store.set_event_review_status("unrelated-review", "Reviewed", unrelated.evidence_ids[0], notes="private unrelated note")
            empty_case = store.create_case("Empty case")
            linked_case = store.create_case("Linked case")
            store.add_triage_to_case(linked_case.id, [linked.id])

            for redact_sensitive in (True, False):
                with self.subTest(redact_sensitive=redact_sensitive):
                    empty_folder = store.export_case_bundle(empty_case.id, target_dir=root / f"empty-{redact_sensitive}",
                                                            redact_sensitive=redact_sensitive)
                    linked_folder = store.export_case_bundle(linked_case.id, target_dir=root / f"linked-{redact_sensitive}",
                                                             redact_sensitive=redact_sensitive)
                    empty_payload = json.loads((empty_folder / "case-bundle.json").read_text(encoding="utf-8"))
                    linked_payload = json.loads((linked_folder / "case-bundle.json").read_text(encoding="utf-8"))
                    self.assertEqual(empty_payload["event_reviews"], [])
                    self.assertEqual({review["fingerprint"] for review in linked_payload["event_reviews"]},
                                     {"linked-review", "linked-fingerprint"})
                    self.assertTrue(all(entry["kind"] == "Action" for entry in empty_payload["timeline"]))
                    for folder in (empty_folder, linked_folder):
                        for name in ("case-bundle.json", "case-notes.md", "case-summary.html"):
                            self.assertNotIn("unrelated.ps1", (folder / name).read_text(encoding="utf-8"))
                    self.assertNotIn("private unrelated note", (empty_folder / "case-bundle.json").read_text(encoding="utf-8"))
                    self.assertNotIn(unrelated.evidence_ids[0], json.dumps(linked_payload["timeline"]))
                    self.assertIn(linked.evidence_ids[0], json.dumps(linked_payload["timeline"]))

    def test_workspace_v2_persists_evidence_runs_and_migrates_v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "workspace.json"
            path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "allowlist": [{"kind": "hash", "value": "d" * 64, "note": "old"}],
                        "triage": [],
                        "cases": [],
                        "baselines": [],
                    }
                ),
                encoding="utf-8",
            )

            store = WorkspaceStore(path)
            store.ingest_scan(_summary([_finding("C:\\Temp\\bad.exe", "d" * 64, 75)]))
            reloaded = WorkspaceStore(path)
            payload = json.loads(path.read_text(encoding="utf-8"))

            self.assertEqual(payload["schema"], "ironshield.workspace.v2")
            self.assertTrue(path.with_suffix(".json.v1.bak").exists())
            self.assertTrue(reloaded.runs)
            self.assertTrue(reloaded.evidence)
            self.assertTrue(reloaded.timeline_entries())
            self.assertTrue(reloaded.search("bad.exe"))

    def test_guided_check_session_persists_children_coverage_and_final_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            session = store.start_guided_check_session("2026-07-31T12:00:00Z")
            store.ingest_scan(
                _summary([_finding("C:\\fixture.txt", "9" * 64, 0)]),
                scan_scope="guided_check",
                parent_run_id=session.id,
            )
            scan_run = store.child_runs(session.id, "scan")[0]
            store.record_guided_check_step(
                session.id,
                "scan",
                status="Done",
                detail="Downloads scan completed.",
                child_run_ids=(scan_run.id,),
                comparable=True,
                fresh=True,
            )
            for step in ("startup", "process", "behavior"):
                store.record_guided_check_step(
                    session.id,
                    step,
                    status="Done",
                    detail="Current snapshot collected; longitudinal comparison is deferred.",
                    comparable=False,
                    fresh=True,
                    limitations=("This collector is not yet a coverage-safe change baseline.",),
                )
            store.record_guided_check_step(
                session.id,
                "posture",
                status="Permission limited",
                detail="A provider returned access denied; unavailable values remain unknown.",
                provider_outcomes=(
                    {
                        "provider": "fixture-provider",
                        "status": "Permission limited",
                        "detail": "Access denied",
                    },
                ),
                comparable=False,
                fresh=True,
                failed=True,
                permission_limited=True,
                limitations=("Unavailable settings are coverage gaps, not clean results.",),
            )
            store.record_guided_check_step(
                session.id,
                "health",
                status="Completed",
                detail="Immutable final health assessment recorded.",
                comparable=True,
                fresh=True,
                references={"assessment_id": "health-current"},
            )
            store.finalize_guided_check_session(
                session.id,
                status="Partial",
                health_assessment_id="health-current",
                live_health_assessment_id="health-current",
                diary_run_id="diary-current",
            )

            reloaded = WorkspaceStore(path)
            restored = reloaded.runs[session.id]
            posture = restored.metadata["steps"]["posture"]

            self.assertEqual(restored.metadata["schema"], "ironshield.guided-check.v1")
            self.assertEqual(restored.status, "Partial")
            self.assertEqual(restored.metadata["health_assessment_id"], "health-current")
            self.assertEqual(restored.metadata["child_run_ids"], [scan_run.id])
            self.assertEqual(reloaded.child_runs(session.id, "scan")[0].id, scan_run.id)
            self.assertTrue(posture["failed"])
            self.assertTrue(posture["permission_limited"])
            self.assertFalse(posture["comparable"])
            self.assertIn("coverage gaps", posture["limitations"][0])
            self.assertTrue(restored.summary["collection_settled"])
            self.assertTrue(restored.summary["trustworthy_health_baseline"])
            self.assertEqual(restored.summary["settled_step_count"], 6)

    def test_event_review_state_persists_and_overlays_timeline_triage_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            event = TimelineEvent(
                timestamp="2026-07-04T12:00:00Z",
                provider="Microsoft-Windows-PowerShell",
                event_id=4104,
                category="powershell_script",
                subject="PowerShell ScriptBlock review-1",
                risk_score=65,
                risk_level="High",
                reasons=[DetectionReason("ps4104_encoded_command", "Historical PowerShell encoded command", "Encoded command marker.", 65)],
                metadata={
                    "event_fingerprint": "event-fingerprint-1",
                    "script_block_id": "review-1",
                    "script_block_text": "powershell.exe -EncodedCommand SQBFAFgA",
                },
            )
            records = store.ingest_behavior(BehaviorSummary(timeline_events=[event]))
            record = records[0]
            evidence_id = record.evidence_ids[0]

            store.set_event_review_status("event-fingerprint-1", "Benign", evidence_id=evidence_id)
            reloaded = WorkspaceStore(path)
            reloaded_record = reloaded.triage[record.id]

            self.assertEqual(reloaded.event_review_status_for_evidence(evidence_id), "Benign")
            self.assertEqual(reloaded.triage_display_status(reloaded_record), "Benign")
            self.assertEqual(reloaded.event_reviews["event-fingerprint-1"].evidence_ids, [evidence_id])

    def test_baseline_diff_reports_added_and_removed_entities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            old_startup = [AuditItem("Updater", "HKCU Run", "old.exe", "old.exe", True, 0, "Clean")]
            old_process = [ProcessItem(1, "old.exe", "C:\\Old\\old.exe", 0, "Clean")]
            old_behavior = BehaviorSummary(
                network_connections=[NetworkConnection("TCP", "10.0.0.2", 5000, "198.51.100.1", 443, "Established")]
            )
            baseline = store.create_baseline("Known good", old_startup, old_process, old_behavior)

            new_startup = [AuditItem("Updater", "HKCU Run", "new.exe", "new.exe", True, 0, "Clean")]
            new_process = [ProcessItem(2, "new.exe", "C:\\New\\new.exe", 0, "Clean")]
            new_behavior = BehaviorSummary(
                network_connections=[NetworkConnection("TCP", "10.0.0.2", 5000, "203.0.113.5", 443, "Established")]
            )
            diff = store.compare_to_baseline(baseline.id, new_startup, new_process, new_behavior)

            self.assertIsNotNone(diff)
            assert diff is not None
            self.assertEqual(diff.change_count, 6)
            self.assertTrue(any("new.exe" in item for item in diff.new_startup))
            self.assertTrue(any("old.exe" in item for item in diff.removed_processes))


def _finding(path: str, sha256: str, score: int) -> ScanFinding:
    return ScanFinding(
        path=path,
        display_path=path,
        sha256=sha256,
        size=12,
        file_type="executable",
        risk_score=score,
        risk_level="High" if score >= 60 else "Medium",
        reasons=[DetectionReason("test_reason", "Test Reason", "Synthetic test reason", score)],
    )


def _summary(findings: list[ScanFinding]) -> ScanSummary:
    return ScanSummary(
        roots=["C:\\Users\\A\\Downloads"],
        findings=findings,
        scanned_count=len(findings),
        cached_count=0,
        started_at="2026-07-04T00:00:00Z",
        finished_at="2026-07-04T00:00:01Z",
        duration_seconds=1.0,
        total_count=len(findings),
    )


if __name__ == "__main__":
    unittest.main()
