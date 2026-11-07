from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.audits import populate_parent_process_fields
from ironshield.background_ingestion import prepare_collection
from ironshield.correlation import correlate_evidence, _links_for_pair
from ironshield.evidence import (EvidenceItem, EvidenceLink, evidence_from_network,
    evidence_from_process, evidence_from_scan_finding, evidence_from_timeline_event)
from ironshield.identity import event_record_key, process_key, utc_timestamp
from ironshield.models import BehaviorSummary, NetworkConnection, ProcessItem, ScanFinding, TimelineEvent
from ironshield.telemetry import evaluate_process_relationships, timeline_event_from_log_row
from ironshield.timeline import build_timeline
from ironshield.workspace import WorkspaceStore


STAMP = "2026-09-22T12:00:00.1234567Z"
GUID = "{12345678-1234-1234-1234-123456789abc}"


def event(record=7, **metadata):
    fields = dict(Computer="lab", Channel="Microsoft-Windows-Sysmon/Operational", EventRecordID=record)
    fields.update(metadata)
    return TimelineEvent(STAMP, "Microsoft-Windows-Sysmon", 1, "process_creation",
        r"C:\Tools\sample.exe", risk_score=45, risk_level="Medium", metadata=fields)


def process(pid=7, created="2026-09-22T10:00:00Z", **kwargs):
    return ProcessItem(pid, "sample.exe", r"C:\Tools\sample.exe", 0, "Clean",
                       process_created_at=created, computer="lab", **kwargs)


def finding(path, digest="a" * 64):
    return ScanFinding(path, path, digest, 4, "executable", 0, "Clean", scanned_at=STAMP)


def relationships(items):
    return {link.relationship for link in correlate_evidence(items)}


class EvidenceIdentityTests(unittest.TestCase):
    def test_event_key_ignores_rendering_but_scopes_host_channel_record_and_time(self):
        original = evidence_from_timeline_event(event(), "first")
        repeated = event()
        repeated.subject = "Translated display text"
        repeated.detail = "A different rendered description"
        self.assertEqual(original.id, evidence_from_timeline_event(repeated, "second").id)
        variants = [event(8), event(Computer="other"), event(Channel="Other/Operational")]
        reused = event()
        reused.timestamp = "2026-09-23T12:00:00.1234567Z"
        variants.append(reused)
        for value in variants:
            with self.subTest(value=value):
                self.assertNotEqual(original.id, evidence_from_timeline_event(value, "first").id)

    def test_timestamp_normalization_preserves_windows_precision(self):
        self.assertEqual(utc_timestamp("2026-09-22T05:00:00.1234567-07:00"), STAMP)
        self.assertNotEqual(utc_timestamp(STAMP), utc_timestamp(STAMP.replace("67", "68")))
        self.assertEqual(utc_timestamp("2026-09-22T12:00:00"), "")

    def test_incomplete_event_identity_does_not_merge_across_runs_or_payloads(self):
        incomplete = event()
        del incomplete.metadata["Channel"]
        first = evidence_from_timeline_event(incomplete, "first")
        self.assertEqual(first.metadata["event_identity_quality"], "collection_only")
        self.assertNotEqual(first.id, evidence_from_timeline_event(incomplete, "second").id)
        different = copy.deepcopy(incomplete)
        different.metadata["Image"] = r"C:\Other\sample.exe"
        self.assertNotEqual(first.id, evidence_from_timeline_event(different, "first").id)
        for field in ("Computer", "Channel", "EventRecordID"):
            candidate = event()
            candidate.metadata.pop(field)
            self.assertFalse(event_record_key(candidate.provider, candidate.event_id, candidate.timestamp, candidate.metadata))

    def test_complete_events_deduplicate_across_save_reload_and_keep_reviews(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            summary = BehaviorSummary(timeline_events=[event(), event()], generated_at="2026-09-22T13:00:00Z")
            records = store.ingest_behavior(summary)
            self.assertEqual(len(records), 1)
            run = next(iter(store.runs.values()))
            self.assertEqual(run.summary["timeline_count"], 1)
            self.assertEqual(run.summary["timeline_observation_count"], 2)
            self.assertEqual(run.summary["suspicious_count"], 1)
            record = records[0]
            item = store.evidence[record.evidence_ids[0]]
            item.case_ids = ["case-kept"]
            store.update_triage_status(record.id, "Benign", "Keep this note")
            store.set_event_review_status(item.metadata["event_fingerprint"], "Benign", item.id, "Reviewed")
            store = WorkspaceStore(path)
            store.ingest_behavior(BehaviorSummary(timeline_events=[event()], generated_at="2026-09-22T14:00:00Z"))
            self.assertEqual(len(store.evidence), 1)
            self.assertEqual(len(store.triage), 1)
            self.assertEqual(store.triage[record.id].notes, "Keep this note")
            self.assertEqual(store.event_review_status_for_evidence(item.id), "Benign")
            saved = store.evidence[item.id]
            self.assertEqual(saved.case_ids, ["case-kept"])
            self.assertEqual(len(saved.metadata["source_run_ids"]), 2)
            for run_id in saved.metadata["source_run_ids"]:
                entries = build_timeline(store.runs.values(), store.evidence.values(), run_ids=[run_id])
                self.assertEqual(sum(entry.kind == "Timeline" for entry in entries), 1)

    def test_distinct_events_with_same_display_get_distinct_triage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            store.ingest_behavior(BehaviorSummary(timeline_events=[event(7), event(8)]))
            self.assertEqual(len(store.evidence), 2)
            self.assertEqual(len(store.triage), 2)

    def test_legacy_event_reuses_id_without_restoring_retained_raw_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = WorkspaceStore(Path(tmp) / "workspace.json")
            old = evidence_from_timeline_event(event(), "old-run")
            old.id = "legacy-id"
            old.metadata.pop("event_identity")
            old.metadata["event_fingerprint"] = "legacy-review"
            old.detail = "[REDACTED BY RETENTION POLICY]"
            old.raw_reference = {}
            store.add_evidence(old)
            store.set_event_review_status("legacy-review", "Benign", old.id, "Keep legacy review")
            store.ingest_behavior(BehaviorSummary(timeline_events=[event()]))
            self.assertEqual(list(store.evidence), ["legacy-id"])
            self.assertEqual(store.evidence[old.id].detail, old.detail)
            self.assertEqual(store.evidence[old.id].raw_reference, {})
            self.assertEqual(store.event_review_for_evidence(old.id).notes, "Keep legacy review")

    def test_defender_event_identity_includes_host(self):
        metadata = dict(raw_event_reference={"computer": "lab", "channel": "Defender/Operational", "event_record_id": "12"})
        first = event_record_key("Microsoft-Windows-Windows Defender", 1121, STAMP, metadata)
        metadata["raw_event_reference"]["computer"] = "other"
        self.assertNotEqual(first, event_record_key("Microsoft-Windows-Windows Defender", 1121, STAMP, metadata))

    def test_security_process_create_uses_new_process_pid_not_creator_or_writer(self):
        xml = f'''<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4688</EventID><TimeCreated SystemTime="{STAMP}"/><Execution ProcessID="999"/>
        <EventRecordID>5</EventRecordID><Computer>lab</Computer><Channel>Security</Channel></System>
        <EventData><Data Name="ProcessId">0x64</Data><Data Name="NewProcessId">0xc8</Data>
        <Data Name="NewProcessName">C:\\Tools\\child.exe</Data></EventData></Event>'''
        parsed = timeline_event_from_log_row({"Xml": xml})
        self.assertEqual(parsed.metadata["pid"], "200")
        self.assertEqual(parsed.metadata["parent_pid"], "100")
        self.assertEqual(parsed.metadata["ExecutionProcessId"], "999")
        self.assertIsNone(process_key(parsed.metadata))  # No creation time or GUID.

    def test_saved_xml_recovers_legacy_channel_without_mutating_metadata(self):
        metadata = dict(Computer="lab", EventRecordID="7", raw_xml=f'''<Event><System>
        <Computer>lab</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
        <EventRecordID>7</EventRecordID><TimeCreated SystemTime="{STAMP}"/></System></Event>''')
        key = event_record_key("Microsoft-Windows-Sysmon", 1, STAMP, metadata)
        expected = event_record_key(event().provider, 1, STAMP, event().metadata)
        self.assertEqual(key, expected)
        self.assertNotIn("Channel", metadata)

    def test_background_repeat_preserves_unsaved_case_assignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            store.ingest_behavior(BehaviorSummary(timeline_events=[event()], generated_at="2026-09-22T13:00:00Z"))
            item = next(iter(store.evidence.values()))
            item.case_ids.append("unsaved-case")
            update = prepare_collection(path, "behavior_complete",
                (BehaviorSummary(timeline_events=[event()], generated_at="2026-09-22T14:00:00Z"), [], False))
            update.apply(store)
            self.assertEqual(len([value for value in store.evidence.values() if value.type == "Timeline"]), 1)
            self.assertEqual(store.evidence[item.id].case_ids, ["unsaved-case"])
            self.assertEqual(len(store.evidence[item.id].metadata["source_run_ids"]), 2)

    def test_identical_file_copies_retain_both_paths_and_content_change_is_context(self):
        first = evidence_from_scan_finding(finding(r"C:\A\sample.exe"), "run")
        copy_file = evidence_from_scan_finding(finding(r"C:\B\sample.exe"), "run")
        replaced = evidence_from_scan_finding(finding(r"C:\A\sample.exe", "b" * 64), "run2")
        self.assertNotEqual(first.id, copy_file.id)
        self.assertIn("same_hash", relationships([first, copy_file]))
        links = correlate_evidence([first, replaced])
        self.assertEqual([(link.relationship, link.confidence) for link in links], [("path_content_changed", "contextual")])
        first.metadata["sha256"] = copy_file.metadata["sha256"] = "unknown"
        self.assertNotIn("same_hash", relationships([first, copy_file]))

    def test_socket_identity_includes_local_endpoint(self):
        first = NetworkConnection("TCP", "10.0.0.1", 1000, "203.0.113.1", 443, "Established", pid=7)
        second = copy.deepcopy(first)
        second.local_port = 1001
        self.assertNotEqual(evidence_from_network(first, "run").id, evidence_from_network(second, "run").id)

    def test_command_links_require_complete_path_tokens(self):
        target = evidence_from_scan_finding(finding(r"C:\A\sample.exe"), "run")
        command = evidence_from_process(process(command_line="sample.exe"), "run")
        for text in ("sample.exe", r"C:\B\sample.exe", r"C:\A\sample.exe.bak", r"C:\A\sample.exe-more"):
            command.metadata["command_line"] = text
            self.assertNotIn("startup_command_path", relationships([command, target]), text)
        command.metadata["command_line"] = r'"C:\A\sample.exe" --quiet'
        self.assertIn("startup_command_path", relationships([command, target]))

    def test_process_instance_and_parent_links_reject_pid_reuse_and_missing_identity(self):
        parent = evidence_from_process(process(), "run1")
        repeated = evidence_from_process(process(), "run2")
        self.assertIn("same_process_instance", relationships([parent, repeated]))
        reused = evidence_from_process(process(created="2026-09-22T11:00:00Z"), "run2")
        self.assertNotIn("same_process_instance", relationships([parent, reused]))
        child = evidence_from_process(process(8, "2026-09-22T10:30:00Z", parent_pid=7,
            parent_process_created_at="2026-09-22T10:00:00Z"), "run3")
        self.assertIn("process_parent_child", relationships([parent, child]))
        self.assertNotIn("process_parent_child", relationships([reused, child]))
        child.metadata.pop("parent_process_created_at")
        self.assertNotIn("process_parent_child", relationships([parent, child]))
        repeated.metadata["computer"] = "other"
        self.assertNotIn("same_process_instance", relationships([parent, repeated]))

    def test_snapshot_parent_rules_do_not_attribute_reused_pid(self):
        parent = process(created="2026-09-22T10:00:01Z")
        parent.name = "WINWORD.EXE"
        child = process(8, "2026-09-22T10:00:00Z", parent_pid=7)
        child.name = "cmd.exe"
        populate_parent_process_fields([parent, child])
        self.assertIsNone(child.parent_name)
        self.assertEqual(evaluate_process_relationships([parent, child]), [])
        parent.process_created_at = "2026-09-22T10:00:00Z"
        child.process_created_at = "2026-09-22T10:00:00.1Z"
        populate_parent_process_fields([parent, child])
        self.assertEqual(child.parent_process_created_at, parent.process_created_at)
        self.assertTrue(evaluate_process_relationships([parent, child]))

    def test_xml_process_subject_does_not_use_event_writer_pid(self):
        xml = f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
          <Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
          <TimeCreated SystemTime="{STAMP}"/><EventRecordID>77</EventRecordID>
          <Execution ProcessID="999"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
          <Computer>lab</Computer></System><EventData>
          <Data Name="ProcessId">42</Data><Data Name="ProcessGuid">{GUID}</Data>
          <Data Name="Image">C:\\Tools\\sample.exe</Data>
          <Data Name="Hashes">SHA256={'a' * 64}</Data></EventData></Event>'''
        parsed = timeline_event_from_log_row(dict(Xml=xml, Message="ProcessId: 123\nImage: C:\\Wrong.exe"))
        self.assertEqual(parsed.metadata["pid"], "42")
        self.assertEqual(parsed.metadata["ExecutionProcessId"], "999")
        self.assertEqual(parsed.metadata["process_path"], r"C:\Tools\sample.exe")
        item = evidence_from_timeline_event(parsed, "run")
        self.assertEqual(process_key(item.metadata), ("guid", "lab", GUID.strip("{}")))
        self.assertEqual(item.metadata["sha256"], "a" * 64)
        self.assertEqual(item.metadata["event_identity_quality"], "source_record")

    def test_indexed_correlations_equal_pairwise_and_incremental_results(self):
        items = [evidence_from_scan_finding(finding(fr"C:\Files\{i}.exe", ("a" if i < 2 else "b") * 64), "run") for i in range(4)]
        items += [evidence_from_process(process(), "run"), evidence_from_timeline_event(event(ProcessGuid=GUID), "run")]
        items += [EvidenceItem("posture", "PostureChange", "run", "RTP", "RTP", "RTP",
                    observed_at=STAMP, metadata={"setting_id": "defender.real_time_protection"}),
                  EvidenceItem("config", "Timeline", "run", "Config", "Config", "Config",
                    observed_at=STAMP, metadata={"control": "DefenderConfig", "target": "DisableRealtimeMonitoring"})]
        def keys(links):
            return {(v.source_evidence_id, v.target_evidence_id, v.relationship, v.confidence) for v in links}
        expected = [link for i, left in enumerate(items) for right in items[i+1:] for link in _links_for_pair(left, right)]
        full = correlate_evidence(items)
        self.assertEqual(keys(full), keys(expected))
        old = correlate_evidence(items[:-1])
        self.assertEqual(keys(full), keys(correlate_evidence(items, changed_ids={items[-1].id}, existing_links=old)))
        stale = EvidenceLink(items[0].id, items[-1].id, "same_subject", "contextual", "legacy")
        self.assertEqual(keys(full), keys(correlate_evidence(items, changed_ids=set(), existing_links=[stale])))

    def test_unrelated_same_name_records_do_not_trigger_pairwise_work(self):
        items = [evidence_from_process(ProcessItem(i, "worker.exe", fr"C:\Apps\{i}\worker.exe", 0, "Clean"), "run") for i in range(1000)]
        with patch("ironshield.correlation._links_for_pair", wraps=_links_for_pair) as pairs:
            self.assertEqual(correlate_evidence(items), [])
            self.assertEqual(pairs.call_count, 0)


if __name__ == "__main__":
    unittest.main()
