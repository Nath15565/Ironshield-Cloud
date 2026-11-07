"""Regressions for the observed zero-exit, error-plus-false Secure Boot response."""
import unittest
from ironshield.posture.windows_sources import PowerShellJsonSource, CommandOutput, SourceStatus, SourceResult
from ironshield.posture.monitors import DeviceSecurityMonitor
from ironshield.posture.contracts import CollectionContext
from ironshield.posture.models import MachineContext, SettingState


class Source:
    def __init__(self, values=None):
        self.values = values or {}
        self.calls = []

    def query(self, key, cancel_event=None):
        self.calls.append(key)
        return self.values.get(key, SourceResult("fixture:" + key, SourceStatus.COLLECTED,
            data={"found": False, "value": None, "value_type": None}))


def device(primary, fallback=None, registry_extra=None):
    powershell = Source({"secure_boot": primary})
    values = dict(registry_extra or {})
    if fallback is not None:
        values["secure_boot_state"] = fallback
    registry = Source(values)
    context = CollectionContext("2026-09-21T00:00:00Z", MachineContext("fixture", "a" * 64, "64-bit", "Windows", "11", "26100", "b" * 64), powershell, registry)
    result = DeviceSecurityMonitor().collect(context)
    return {item.setting_id: item for item in result.settings}, registry


def recorded(value=1, found=True, value_type=4):
    return SourceResult("registry:secure_boot_state", SourceStatus.COLLECTED,
                        data={"found": found, "value": value, "value_type": value_type})


class PostureQueryErrorTests(unittest.TestCase):
    def test_zero_exit_with_access_error_and_false_output_is_not_collected(self):
        result = PowerShellJsonSource(platform="nt", executor=lambda *_:
            CommandOutput(0, '{"SecureBootEnabled":false}', "UnauthorizedAccessException: Access was denied.")).query("secure_boot")
        self.assertEqual(result.status, SourceStatus.PERMISSION_LIMITED)
        self.assertIsNone(result.data)

    def test_error_alongside_json_is_rejected_for_every_collector(self):
        for key in ("device_guard", "firewall_profiles", "defender_status", "pending_restart", "windows_update"):
            with self.subTest(key=key):
                result = PowerShellJsonSource(platform="nt", executor=lambda *_:
                    CommandOutput(0, '{"Enabled":false}', "Localized provider error")).query(key)
                self.assertNotEqual(result.status, SourceStatus.COLLECTED)
                self.assertIsNone(result.data)

    def test_denied_firmware_query_uses_explicit_windows_recorded_state(self):
        denied = SourceResult("powershell:secure_boot", SourceStatus.PERMISSION_LIMITED, detail="Access denied")
        for value, expected in ((1, SettingState.ENABLED), (0, SettingState.DISABLED)):
            with self.subTest(value=value):
                settings, _ = device(denied, recorded(value))
                setting = settings["device.secure_boot"]
                self.assertEqual(setting.state, expected)
                self.assertEqual(setting.source, "registry:secure_boot_state")
                self.assertEqual(setting.metadata["evidence_basis"], "windows_recorded_boot_state")
                self.assertEqual(setting.metadata["firmware_query_status"], "Permission limited")

    def test_missing_invalid_or_unreadable_fallback_never_becomes_disabled(self):
        denied = SourceResult("powershell:secure_boot", SourceStatus.PERMISSION_LIMITED)
        for fallback in (recorded(None, False), recorded(2), recorded("1", value_type=1), recorded(None),
                         SourceResult("registry:secure_boot_state", SourceStatus.PERMISSION_LIMITED)):
            with self.subTest(fallback=fallback):
                settings, _ = device(denied, fallback)
                self.assertEqual(settings["device.secure_boot"].state, SettingState.UNAVAILABLE)
                self.assertIsNone(settings["device.secure_boot"].value)

    def test_successful_firmware_query_is_not_overridden_by_registry(self):
        primary = SourceResult("powershell:secure_boot", SourceStatus.COLLECTED, data={"SecureBootEnabled": False})
        settings, registry = device(primary, recorded(1))
        self.assertEqual(settings["device.secure_boot"].state, SettingState.DISABLED)
        self.assertNotIn("secure_boot_state", registry.calls)

    def test_lsa_off_registry_setting_does_not_claim_runtime_disabled(self):
        primary = SourceResult("powershell:secure_boot", SourceStatus.COLLECTED, data={"SecureBootEnabled": True})
        settings, _ = device(primary, registry_extra={"lsa_run_as_ppl": recorded(0)})
        lsa = settings["device.lsa_protection"]
        self.assertEqual(lsa.state, SettingState.UNKNOWN)
        self.assertFalse(lsa.value["configured"])
        self.assertIsNone(lsa.value["running"])
        from ironshield.health.engine import _setting_health_fraction
        from datetime import datetime, timezone
        self.assertIsNone(_setting_health_fraction("device.lsa_protection", lsa, datetime.now(timezone.utc)))


if __name__ == "__main__":
    unittest.main()
