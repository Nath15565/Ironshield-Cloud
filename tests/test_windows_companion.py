import copy
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import tempfile
import threading
import unittest

from ironshield import windows_companion as w
from ironshield.policy import PilotPolicy
from ironshield.posture.windows_sources import SourceResult, SourceStatus, CommandOutput, _CommandTimedOut, PowerShellJsonSource
from ironshield.redaction import redact


def event(**updates):
    row = {"Provider": "Microsoft-Windows-Wininit", "Id": 12, "Level": "4", "RecordId": 7,
           "Time": "2026-09-22T11:00:00Z"}
    row.update(updates)
    return row


def boot(rows=None, **updates):
    data = {"BootTime": "2026-09-22T10:00:00Z", "ObservedAt": "2026-09-22T12:00:00Z",
            "Rows": [event()] if rows is None else rows}
    data.update(updates)
    return SourceResult("powershell:lsa_boot", SourceStatus.COLLECTED, data)


class Source:
    def __init__(self, values=None):
        self.values = values or {}
        self.calls = []

    def query(self, key, cancel=None):
        self.calls.append(key)
        if cancel and cancel.is_set():
            return SourceResult(key, SourceStatus.CANCELLED)
        return self.values.get(key, boot([]) if key == "lsa_boot" else
            SourceResult(key, SourceStatus.COLLECTED, {"Rows": [], "Truncated": False}))


class WindowsCompanionTests(unittest.TestCase):
    def test_lsa_requires_correct_provider_level_and_current_boot(self):
        self.assertTrue(w.lsa_boot_evidence(boot())["running"])
        for row in (event(Provider="other"), event(Id=13), event(Level="0"), event(Level="unknown"),
                    event(Time="2026-09-21T11:00:00Z"), event(Time="2026-09-23T11:00:00Z"), event(Time="bad")):
            with self.subTest(row=row):
                self.assertIsNone(w.lsa_boot_evidence(boot([row])))

    def test_missing_or_denied_lsa_is_not_off(self):
        for value in (boot([]), boot(BootTime=None), boot(ObservedAt=None),
                      SourceResult("lsa_boot", SourceStatus.PERMISSION_LIMITED)):
            self.assertIsNone(w.lsa_boot_evidence(value))
        self.assertEqual(w.collect(source=Source())["sections"]["lsa_boot"]["runtime"], "Unknown")

    def test_lsa_boot_evidence_overrides_off_preference_in_posture(self):
        from ironshield.posture.monitors import DeviceSecurityMonitor
        from ironshield.posture.contracts import CollectionContext
        from ironshield.posture.models import MachineContext, SettingState
        ps = Source({"lsa_boot": boot()})
        reg = Source({"lsa_run_as_ppl": SourceResult("registry:lsa_run_as_ppl", SourceStatus.COLLECTED,
                    {"found": True, "value": 0, "value_type": 4})})
        context = CollectionContext(w.now(), MachineContext("test", "a", "64", "Windows", "11", "1", "b"), ps, reg)
        lsa = next(s for s in DeviceSecurityMonitor().collect(context).settings if s.setting_id == "device.lsa_protection")
        self.assertEqual(lsa.state, SettingState.ENABLED)
        self.assertIs(lsa.value["configured"], False)
        self.assertIs(lsa.value["running"], True)
        self.assertEqual(lsa.source, "powershell:lsa_boot")

    def test_activity_retains_attribution_without_clean_or_resolved_verdict(self):
        row = {"Id": 1117, "Provider": "Microsoft-Windows-Windows Defender", "Time": w.now(),
               "RecordId": 2, "Fields": {"Threat Name": "Fixture", "Action Name": "Quarantine"}}
        source = Source({"defender_activity": SourceResult("events", SourceStatus.COLLECTED,
                        {"Rows": [row], "Truncated": False})})
        report = w.collect(source=source)
        self.assertEqual(report["sections"]["defender_activity"]["rows"][0]["Summary"], "Threat action recorded")
        self.assertNotIn("resolved", report)
        self.assertEqual(source.calls, list(w.SECTIONS))

    def test_wrong_event_provider_or_unknown_id_is_not_defender_evidence(self):
        for updates in ({"Provider": "Other"}, {"Id": 9999}, {"Time": "bad"}, {"Fields": []}):
            row = dict(Id=1116, Provider="Microsoft-Windows-Windows Defender", Time=w.now(), Fields={})
            row.update(updates)
            report = w.collect(source=Source({"defender_activity": SourceResult("events", SourceStatus.COLLECTED,
                {"Rows": [row], "Truncated": False})}))
            self.assertEqual(report["sections"]["defender_activity"]["status"], "Malformed")
            self.assertEqual(report["sections"]["defender_activity"]["rows"], [])

    def test_limit_and_failure_do_not_look_like_complete_empty_inventory(self):
        for result, expected in (
            (SourceResult("tasks", SourceStatus.COLLECTED, {"Rows": [], "Truncated": True}), "Partial"),
            (SourceResult("tasks", SourceStatus.PERMISSION_LIMITED), "Permission limited"),
            (SourceResult("tasks", SourceStatus.COLLECTED, {}), "Malformed"),
            (SourceResult("tasks", SourceStatus.COLLECTED, {"Rows": [], "Truncated": "false"}), "Malformed"),
            (SourceResult("tasks", SourceStatus.COLLECTED, {"Rows": [{}] * 2001, "Truncated": False}), "Malformed")):
            report = w.collect(source=Source({"scheduled_tasks": result}))
            self.assertEqual(report["sections"]["scheduled_tasks"]["status"], expected)

    def test_comparisons_require_two_complete_observations(self):
        before = w.collect(source=Source())
        after = copy.deepcopy(before)
        before["sections"]["services"]["rows"] = [{"Name": "a"}]
        after["sections"]["services"]["status"] = "Partial"
        self.assertEqual(w.changes(before, after)["services"]["status"], "Not compared")
        self.assertEqual(w.changes(None, after)["services"]["status"], "Not compared")

    def test_comparison_tracks_configuration_not_ordinary_runtime_changes(self):
        before = w.collect(source=Source())
        before["sections"]["services"]["rows"] = [{"Name": "a", "PathName": "old", "State": "Stopped", "ProcessId": 0}, {"Name": "gone"}]
        after = copy.deepcopy(before)
        after["sections"]["services"]["rows"] = [{"Name": "a", "PathName": "old", "State": "Running", "ProcessId": 7}, {"Name": "new"}]
        diff = w.changes(before, after)["services"]
        self.assertEqual(diff["modified"], [])
        self.assertEqual(diff["added"], ["new"])
        self.assertEqual(diff["removed"], ["gone"])
        after["sections"]["services"]["rows"][0]["PathName"] = "changed"
        self.assertEqual(w.changes(before, after)["services"]["modified"], ["a"])

    def test_duplicate_inventory_identity_prevents_comparison(self):
        report = w.collect(source=Source())
        report["sections"]["services"]["rows"] = [{"Name": "a"}, {"Name": "a"}]
        self.assertEqual(w.changes(report, report)["services"]["status"], "Not compared")

    def test_saved_snapshots_compare_and_do_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = w.collect(source=Source()), w.collect(source=Source())
            w.save_snapshot(first, tmp)
            w.save_snapshot(second, tmp)
            self.assertEqual(second["previous_id"], first["id"])
            self.assertEqual(w.load_latest(tmp)["id"], second["id"])
            with self.assertRaises(ValueError):
                w.save_snapshot(second, tmp)

    def test_expired_snapshots_are_not_compared_or_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = w.collect(source=Source())
            first["collected_at"] = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
            old = w.save_snapshot(first, tmp)
            self.assertIsNone(w.load_latest(tmp))
            second = w.collect(source=Source())
            w.save_snapshot(second, tmp)
            self.assertFalse(old.exists())
            self.assertIsNone(second["previous_id"])

    def test_corrupt_history_is_preserved_and_blocks_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = w.collect(source=Source())
            path = w.save_snapshot(first, tmp)
            path.write_text("broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                w.save_snapshot(w.collect(source=Source()), tmp)
            self.assertEqual(path.read_text(), "broken")

    def test_actions_obey_policy_before_invoking_windows(self):
        def forbidden(*args):
            self.fail("Windows must not be invoked")
        for action in w.ACTION_COMMANDS:
            for policy in (PilotPolicy(mode="audit"), PilotPolicy(remediation_enabled=False)):
                self.assertEqual(w.run_action(action, policy, confirm_restart=True, executor=forbidden)["status"], "blocked")
        for action in ("quick", "full", "offline"):
            self.assertEqual(w.run_action(action, PilotPolicy(allowed_scan_roots=("C:/Allowed",)),
                                         confirm_restart=True, executor=forbidden)["status"], "blocked")

    def test_offline_requires_explicit_restart_confirmation(self):
        calls = []
        executor = lambda *args: calls.append(args) or CommandOutput(0, '{"ok":true}')
        self.assertEqual(w.run_action("offline", PilotPolicy(), executor=executor, platform="nt")["status"], "blocked")
        self.assertEqual(calls, [])
        result = w.run_action("offline", PilotPolicy(), executor=executor, platform="nt", confirm_restart=True)
        self.assertEqual(result["status"], "command_returned")
        self.assertIn("Start-MpWDOScan", calls[0][0][-1])

    def test_command_success_is_not_a_clean_verdict(self):
        for action in ("quick", "full", "update"):
            result = w.run_action(action, PilotPolicy(), platform="nt", executor=lambda *_: CommandOutput(0, '{"ok":true}'))
            self.assertEqual(result["status"], "command_returned")
            self.assertNotIn("clean", result)
            self.assertNotIn("detections", result)

    def test_zero_exit_with_error_is_not_success(self):
        result = w.run_action("quick", PilotPolicy(), platform="nt", executor=lambda *_: CommandOutput(0, '{"ok":true}', "Access denied"))
        self.assertEqual(result["status"], "failed")

    def test_timeout_does_not_claim_windows_scan_was_cancelled(self):
        def timeout(*args):
            raise _CommandTimedOut()
        result = w.run_action("full", PilotPolicy(), platform="nt", executor=timeout)
        self.assertEqual(result["status"], "wait_stopped")
        self.assertIn("may continue", result["detail"])

    def test_cancel_before_request_does_not_launch(self):
        cancel = threading.Event()
        cancel.set()
        self.assertEqual(w.run_action("quick", PilotPolicy(), platform="nt", cancel=cancel,
            executor=lambda *_: self.fail("must not launch"))["status"], "cancelled")

    def test_arbitrary_operation_is_never_interpolated(self):
        self.assertEqual(w.run_action("quick; anything", PilotPolicy(), executor=lambda *_: self.fail("must not launch"))["status"], "blocked")

    def test_new_command_fields_redact_without_changing_local_evidence(self):
        local = {"PathName": "app.exe /private-data foo", "Actions": [{"Arguments": "secret-content"}],
                 "Fields": {"Path": "CmdLine:app.exe private-data"}}
        exported = redact(local)
        self.assertNotIn("private-data", str(exported))
        self.assertNotIn("secret-content", str(exported))
        self.assertIn("secret-content", str(local))

    def test_read_query_errors_stay_limited(self):
        for key in w.SECTIONS:
            result = PowerShellJsonSource(platform="nt", executor=lambda *_: CommandOutput(0, '{"Rows":[]}', 'Access denied')).query(key)
            self.assertEqual(result.status, SourceStatus.PERMISSION_LIMITED)
            self.assertIsNone(result.data)

    def test_missing_inventory_fields_are_not_complete(self):
        for key in ("services", "scheduled_tasks", "firewall_rules"):
            report = w.collect(source=Source({key: SourceResult(key, SourceStatus.COLLECTED,
                {"Rows": [{"Name": "incomplete"}], "Truncated": False})}))
            self.assertEqual(report["sections"][key]["status"], "Malformed")

    def test_task_disable_is_a_configuration_change(self):
        before = w.collect(source=Source())
        before["sections"]["scheduled_tasks"]["rows"] = [{"Name": "task", "Enabled": True, "State": "Ready"}]
        after = copy.deepcopy(before)
        after["sections"]["scheduled_tasks"]["rows"][0].update(Enabled=False, State="Disabled")
        delta = w.changes(before, after)["scheduled_tasks"]
        self.assertEqual(delta["modified"], ["task"])
        self.assertTrue(delta["details"][0]["before"]["Enabled"])
        self.assertFalse(delta["details"][0]["after"]["Enabled"])

    def test_cli_audit_refusal_and_offline_confirmation(self):
        import io
        import os
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from ironshield.cli import main
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"IRONSHIELD_HOME": tmp}), \
             patch("ironshield.cli.load_policy", return_value=PilotPolicy(mode="audit")), \
             patch.object(w, "_execute_command") as execute, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["windows", "quick", "--json"]), 6)
            self.assertEqual(json.loads(output.getvalue())["status"], "blocked")
            execute.assert_not_called()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"IRONSHIELD_HOME": tmp}), \
             patch("ironshield.cli.load_policy", return_value=PilotPolicy()), \
             patch.object(w, "_execute_command") as execute, redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["windows", "offline", "--json"]), 6)
            self.assertIn("restart confirmation", json.loads(output.getvalue())["detail"])
            execute.assert_not_called()

    def test_cli_collect_is_read_only_and_reports_partial(self):
        import io
        import os
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from ironshield.cli import main
        fixture = w.collect(source=Source({"services": SourceResult("services", SourceStatus.PERMISSION_LIMITED)}))
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"IRONSHIELD_HOME": tmp}), \
             patch("ironshield.cli.load_policy", return_value=PilotPolicy(mode="audit")), \
             patch.object(w, "collect", return_value=fixture), patch.object(w, "run_action") as action, \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["windows", "collect", "--json"]), 10)
            action.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["sections"]["services"]["status"], "Permission limited")
            self.assertEqual(w.load_latest(tmp)["id"], fixture["id"])


if __name__ == "__main__":
    unittest.main()
