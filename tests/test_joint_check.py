from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from ironshield.joint_check import (
    CheckStopped, Deadline, DefenderClient, _HEADER, _SCAN, _SNAPSHOT,
    correlate, load_latest, matches_target, result_text, run_joint_check, save_result, validate_target,
)
from ironshield.policy import PilotPolicy
from ironshield.scanner import MalwareRiskScanner, ScannerConfig


def snapshot(records=(), active=True):
    return {"ok": True, "state": {"AntivirusEnabled": active, "AMRunningMode": "Normal"}, "records": list(records)}


class FakeDefender:
    def __init__(self, before=None, after=None, action=None, response=None):
        self.before = snapshot() if before is None else before
        self.after = snapshot() if after is None else after
        self.action = action
        self.response = {"ok": True, "completed": True} if response is None else response
        self.calls = []

    def snapshot(self, path, deadline):
        deadline.check()
        self.calls.append("snapshot")
        return deepcopy(self.before if self.calls.count("snapshot") == 1 else self.after)

    def scan(self, path, deadline):
        self.calls.append("scan")
        if self.action:
            self.action(path)
        deadline.check()
        return self.response


class JointCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "ordinary.txt"
        self.path.write_text("An ordinary harmless text file.")
        self.env = patch.dict("os.environ", {"IRONSHIELD_HOME": str(self.root / "app")})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.scanner = MalwareRiskScanner(ScannerConfig(use_signature_check=False, cache_enabled=False))

    def run_check(self, client, **kwargs):
        return run_joint_check(self.path, kwargs.pop("policy", PilotPolicy()), client=client, scanner=self.scanner, **kwargs)

    def record(self, when=None, **kwargs):
        result = {"DetectionID": "test-id", "ThreatID": "123", "Resources": ["file:" + str(self.path)],
                  "InitialDetectionTime": when or datetime.now(timezone.utc).isoformat(),
                  "LastThreatStatusChangeTime": when or datetime.now(timezone.utc).isoformat(),
                  "ThreatStatusID": 3, "ActionSuccess": True, "AdditionalActionsBitMask": 0}
        result.update(kwargs)
        return result

    def test_ordinary_file_with_two_results_and_no_safety_promise(self):
        client = FakeDefender()
        result = self.run_check(client)
        self.assertEqual(client.calls, ["snapshot", "scan", "snapshot"])
        self.assertEqual(result["defender"]["status"], "no_matching_detection_reported")
        self.assertEqual(result["file_state"], "unchanged")
        self.assertIsNotNone(result["ironshield"]["sha256"])
        self.assertIn("not a guarantee", result_text(result))

    def test_static_warning_is_not_erased_by_defender_absence(self):
        self.path = self.root / "indirect.cmd"
        self.path.write_text('mshta.exe https://example.invalid/inert')
        result = self.run_check(FakeDefender())
        self.assertIn("IronShield found indicators", result["summary"])
        self.assertGreaterEqual(result["ironshield"]["risk_score"], 25)

    def test_historical_detection_is_not_new(self):
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        result = self.run_check(FakeDefender(snapshot([old]), snapshot([old])))
        self.assertEqual(result["defender"]["fresh_records"], [])
        self.assertEqual(len(result["defender"]["historical_records"]), 1)
        self.assertIn("history needs review", result["summary"])

    def test_realtime_off_is_visible_without_changing_scan_result(self):
        state = snapshot()
        state["state"]["RealTimeProtectionEnabled"] = False
        result = self.run_check(FakeDefender(before=state, after=state))
        self.assertIn("Real-time protection was reported OFF", result_text(result))
        self.assertEqual(result["defender"]["status"], "no_matching_detection_reported")

    def test_unchanged_record_with_current_timestamp_is_still_history(self):
        r = self.record()
        result = self.run_check(FakeDefender(before=snapshot([r]), after=snapshot([r])))
        self.assertEqual(result["defender"]["fresh_records"], [])

    def test_existing_record_with_fresh_status_update_is_visible(self):
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), ThreatStatusID=1, ActionSuccess=False)
        client = FakeDefender(before=snapshot([old]))
        client.action = lambda _: setattr(client, "after", snapshot([self.record()]))
        self.assertEqual(len(self.run_check(client)["defender"]["fresh_records"]), 1)

    def test_unrelated_detection_does_not_get_assigned_to_file(self):
        client = FakeDefender()
        client.action = lambda _: setattr(client, "after", snapshot([self.record(Resources=["file:C:\\other.exe"])]))
        self.assertEqual(self.run_check(client)["defender"]["fresh_records"], [])

    def test_hash_is_rechecked_even_if_stat_identity_is_unchanged(self):
        with patch("ironshield.joint_check._identity", return_value=(1, 1, 1, 1, 1)):
            result = self.run_check(FakeDefender(action=lambda path: path.write_text("replacement bytes")))
        self.assertEqual(result["file_state"], "changed")

    def test_modified_during_static_scan_is_not_sent_to_defender(self):
        original = self.scanner.scan_file
        client = FakeDefender()
        def scan(*args, **kwargs):
            result = original(*args, **kwargs)
            self.path.write_text("changed while inspecting")
            return result
        with patch.object(self.scanner, "scan_file", side_effect=scan):
            result = self.run_check(client)
        self.assertNotIn("scan", client.calls)
        self.assertEqual(result["file_state"], "changed")

    def test_old_history_newly_visible_does_not_become_fresh(self):
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        result = self.run_check(FakeDefender(after=snapshot([old])))
        self.assertEqual(result["defender"]["fresh_records"], [])

    def test_history_does_not_disappear_when_provider_drops_record(self):
        old = self.record((datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
        result = self.run_check(FakeDefender(before=snapshot([old])))
        self.assertEqual(len(result["defender"]["historical_records"]), 1)

    def test_defender_quarantine_is_reported_without_second_action(self):
        client = FakeDefender()
        def quarantine(path):
            path.unlink()  # Fake remediation of our harmless temporary file only.
            client.after = snapshot([self.record()])
        client.action = quarantine
        result = self.run_check(client)
        self.assertEqual(result["file_state"], "missing")
        self.assertEqual(result["defender"]["status"], "detection_reported")
        self.assertIn("protective action", result["summary"])
        self.assertIn("quarantined", result_text(result))

    def test_additional_actions_are_not_reported_as_resolved(self):
        client = FakeDefender()
        client.action = lambda _: setattr(client, "after", snapshot([self.record(AdditionalActionsBitMask=8)]))
        result = self.run_check(client)
        self.assertIn("requiring review", result["summary"])

    def test_failed_action_is_not_reported_as_resolved(self):
        client = FakeDefender()
        client.action = lambda _: setattr(client, "after", snapshot([self.record(ActionSuccess=False)]))
        self.assertIn("requiring review", self.run_check(client)["summary"])

    def test_background_detection_does_not_prove_scan_causality(self):
        client = FakeDefender()
        client.action = lambda _: setattr(client, "after", snapshot([self.record()]))
        self.assertIn("Real-time protection", self.run_check(client)["defender"]["detail"])

    def test_replaced_file_invalidates_combined_conclusion(self):
        result = self.run_check(FakeDefender(action=lambda path: path.write_text("A replacement file")))
        self.assertEqual(result["file_state"], "changed")
        self.assertEqual(result["defender"]["status"], "target_changed")

    def test_replacement_and_detection_both_visible(self):
        client = FakeDefender()
        def replace(path):
            path.write_text("replacement")
            client.after = snapshot([self.record()])
        client.action = replace
        result = self.run_check(client)
        self.assertIn("file changed", result["summary"])
        self.assertIn("Defender also", result["summary"])

    def test_disappearance_without_evidence_not_called_quarantine(self):
        result = self.run_check(FakeDefender(action=lambda path: path.unlink()))
        self.assertEqual(result["defender"]["status"], "target_changed")
        self.assertEqual(result["defender"]["fresh_records"], [])

    def test_read_triggers_realtime_action_before_requested_scan(self):
        client = FakeDefender()
        original = self.scanner.scan_file
        def read(*args, **kwargs):
            finding = original(*args, **kwargs)
            self.path.unlink()
            client.after = snapshot([self.record()])
            return finding
        with patch.object(self.scanner, "scan_file", side_effect=read):
            result = self.run_check(client)
        self.assertNotIn("scan", client.calls)
        self.assertEqual(result["defender"]["status"], "detection_reported")

    def test_permission_failure_preserves_static_result(self):
        client = FakeDefender(before={"ok": False, "status": "permission_limited", "detail": "Access denied"})
        result = self.run_check(client)
        self.assertIsNotNone(result["ironshield"])
        self.assertNotIn("scan", client.calls)
        self.assertEqual(result["defender"]["status"], "permission_limited")

    def test_inactive_defender_is_not_scanned(self):
        client = FakeDefender(before=snapshot(active=False))
        self.assertEqual(self.run_check(client)["defender"]["status"], "unavailable")
        self.assertNotIn("scan", client.calls)

    def test_scan_command_failure_does_not_become_no_detection(self):
        result = self.run_check(FakeDefender(response={"ok": False, "status": "failed", "detail": "busy"}))
        self.assertEqual(result["defender"]["status"], "failed")
        self.assertIn("incomplete", result["summary"])

    def test_missing_completion_flag_does_not_become_success(self):
        self.assertFalse(self.run_check(FakeDefender(response={"ok": True}))["defender"]["command_completed"])

    def test_post_scan_history_failure_does_not_become_no_detection(self):
        result = self.run_check(FakeDefender(after={"ok": False, "detail": "unavailable"}))
        self.assertEqual(result["defender"]["status"], "results_unavailable")

    def test_malformed_history_does_not_authorize_scan(self):
        client = FakeDefender(before={"ok": True, "state": {}, "records": {}})
        self.assertNotIn("scan", client.calls)
        self.assertIn("incomplete", self.run_check(client)["summary"])
        self.assertNotIn("scan", client.calls)

    def test_audit_policy_never_requests_remediating_scan(self):
        client = FakeDefender()
        result = self.run_check(client, policy=PilotPolicy(mode="audit"))
        self.assertEqual(client.calls, [])
        self.assertEqual(result["defender"]["status"], "policy_blocked")
        self.assertIsNotNone(result["ironshield"])

    def test_denied_scan_root_stops_before_provider(self):
        client = FakeDefender()
        result = self.run_check(client, policy=PilotPolicy(allowed_scan_roots=(str(self.root / "elsewhere"),)))
        self.assertEqual(client.calls, [])
        self.assertIsNone(result["ironshield"])

    def test_folder_is_refused(self):
        with self.assertRaises(ValueError):
            validate_target(self.root, PilotPolicy())

    def test_reparse_file_is_refused(self):
        original = Path.lstat
        from types import SimpleNamespace
        def lstat(path, *args, **kwargs):
            s = original(path, *args, **kwargs)
            return SimpleNamespace(st_mode=s.st_mode, st_file_attributes=0x400) if path == self.path else s
        with patch.object(Path, "lstat", lstat), self.assertRaises(ValueError):
            validate_target(self.path, PilotPolicy())

    def test_cancelled_before_start_makes_no_provider_call(self):
        event = threading.Event()
        event.set()
        client = FakeDefender()
        result = self.run_check(client, cancel=event)
        self.assertEqual(result["defender"]["status"], "cancelled")
        self.assertEqual(client.calls, [])

    def test_timeout_explains_defender_can_continue(self):
        client = FakeDefender()
        def stop(_):
            raise CheckStopped("timeout")
        client.action = stop
        result = self.run_check(client)
        self.assertEqual(result["defender"]["status"], "timeout")
        self.assertIn("continue independently", result["defender"]["detail"])

    def test_exact_resource_matching_and_archive_container(self):
        self.assertTrue(matches_target(self.record(Resources=["containerfile:" + str(self.path) + ";file:entry.ps1"]), self.path))
        self.assertFalse(matches_target(self.record(Resources=["file:" + str(self.path) + ".other"]), self.path))

    def test_future_or_missing_timestamps_do_not_become_fresh(self):
        for timestamp in (None, "broken", (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()):
            r = self.record(InitialDetectionTime=timestamp, LastThreatStatusChangeTime=timestamp)
            fresh, _ = correlate([], [r], self.path, datetime.now(timezone.utc).isoformat(), datetime.now(timezone.utc).isoformat())
            self.assertEqual(fresh, [])

    def test_missing_detection_identity_not_fresh(self):
        client = FakeDefender()
        client.action = lambda _: setattr(client, "after", snapshot([self.record(DetectionID="")]))
        self.assertEqual(self.run_check(client)["defender"]["fresh_records"], [])

    def test_saved_result_round_trip(self):
        result = self.run_check(FakeDefender())
        destination = save_result(result, self.root)
        self.assertEqual(json.loads(destination.read_text()), result)
        self.assertEqual(json.loads((self.root / "joint-checks/latest.json").read_text()), result)

    def test_expired_saved_result_not_reopened_as_current(self):
        import os
        result = self.run_check(FakeDefender())
        save_result(result, self.root)
        os.utime(self.root / "joint-checks/latest.json", (1, 1))
        with self.assertRaises(ValueError):
            load_latest(self.root)

    def test_provider_passes_untrusted_path_only_as_data(self):
        import base64
        from unittest.mock import Mock
        process = Mock(returncode=0)
        process.communicate.return_value = (b'{"ok":true,"completed":true}', b'')
        path = Path("C:/folder/'$(Write-Host injection).txt")
        with patch("ironshield.joint_check.subprocess.Popen", return_value=process) as popen:
            result = DefenderClient().scan(path, Deadline(threading.Event(), 5))
        self.assertTrue(result["completed"])
        self.assertEqual(popen.call_args.kwargs["env"]["IRONSHIELD_JOINT_TARGET"], str(path))
        script = base64.b64decode(popen.call_args.args[0][-1]).decode("utf-16le")
        self.assertNotIn("injection", script)
        self.assertNotIn("shell", popen.call_args.kwargs)

    def test_provider_rejects_malformed_or_failed_process_output(self):
        from unittest.mock import Mock
        for code, data in ((1, b'{"ok":true}'), (0, b'not-json'), (0, b'[]'), (0, b'{"ok":"yes"}')):
            process = Mock(returncode=code)
            process.communicate.return_value = (data, b'')
            with patch("ironshield.joint_check.subprocess.Popen", return_value=process):
                result = DefenderClient().scan(self.path, Deadline(threading.Event(), 5))
            self.assertFalse(result["ok"])

    def test_provider_cancellation_kills_only_its_client_process(self):
        import subprocess
        from unittest.mock import Mock
        event = threading.Event()
        process = Mock(returncode=0)
        def communicate(timeout=None):
            if timeout:
                event.set()
                raise subprocess.TimeoutExpired('powershell', timeout)
            return b'', b''
        process.communicate.side_effect = communicate
        with patch("ironshield.joint_check.subprocess.Popen", return_value=process), self.assertRaises(CheckStopped):
            DefenderClient().scan(self.path, Deadline(event, 5))
        process.kill.assert_called_once()

    def test_provider_code_has_no_target_interpolation_or_protection_changes(self):
        self.assertIn("$env:IRONSHIELD_JOINT_TARGET", _SCAN)
        self.assertNotIn("Set-MpPreference", _SCAN + _SNAPSHOT)
        self.assertNotIn("DisableRemediation", _SCAN)
        self.assertNotIn("-AsJob", _SCAN)

    def test_cli_reports_incomplete_and_never_overwrites_target(self):
        from ironshield.cli import main
        with patch("ironshield.joint_check.DefenderClient", return_value=FakeDefender(before={"ok": False})), patch("builtins.print"):
            self.assertEqual(main(["check-file", str(self.path), "--output", str(self.root / "result.json")]), 6)
            self.assertEqual(main(["check-file", str(self.path), "--output", str(self.path)]), 4)
        self.assertEqual(self.path.read_text(), "An ordinary harmless text file.")


if __name__ == "__main__":
    unittest.main()
