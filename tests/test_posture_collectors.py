from __future__ import annotations

import threading
import unittest

from ironshield.posture.contracts import CollectionContext
from ironshield.posture.models import MachineContext, SettingState
from ironshield.posture.monitors import (
    DefenderMonitor,
    DeviceSecurityMonitor,
    ExploitProtectionMonitor,
    FastStartupMonitor,
    FirewallMonitor,
    InstalledAntivirusMonitor,
    MachineContextCollector,
    SmartScreenMonitor,
)
from ironshield.posture.windows_sources import SourceResult, SourceStatus


COLLECTED_AT = "2026-07-19T12:00:00+00:00"


class _FakeSource:
    def __init__(self, results: dict[str, SourceResult]) -> None:
        self.results = results
        self.results.setdefault("lsa_boot", SourceResult("fake:lsa_boot", SourceStatus.UNAVAILABLE, detail="No boot fixture supplied."))
        self.calls: list[str] = []

    def query(self, query_id: str, cancel_event=None) -> SourceResult:
        self.calls.append(query_id)
        if cancel_event is not None and cancel_event.is_set():
            return SourceResult(f"fake:{query_id}", SourceStatus.CANCELLED, detail="cancelled")
        return self.results[query_id]


def _ok(query_id: str, data) -> SourceResult:
    return SourceResult(f"fake:{query_id}", SourceStatus.COLLECTED, data=data, detail="fixture")


def _registry(query_id: str, value=None, *, found: bool = True) -> SourceResult:
    return _ok(query_id, {"found": found, "value": value, "value_type": 4 if found else None})


def _machine() -> MachineContext:
    return MachineContext(
        machine_name="LAB-ENDPOINT",
        machine_id_hash="a" * 64,
        architecture="64-bit",
        windows_caption="Windows 11 Pro",
        windows_version="10.0.26100",
        windows_build="26100",
        boot_id="b" * 64,
        boot_time="2026-07-19T10:00:00Z",
    )


def _context(powershell: _FakeSource, registry: _FakeSource) -> CollectionContext:
    return CollectionContext(COLLECTED_AT, _machine(), powershell, registry)


class PostureCollectorTests(unittest.TestCase):
    def test_machine_context_hashes_raw_identifiers_before_returning(self) -> None:
        raw_guid = "11111111-2222-3333-4444-555555555555"
        source = _FakeSource(
            {
                "machine_context": _ok(
                    "machine_context",
                    {
                        "ComputerName": "LAB-ENDPOINT",
                        "Architecture": "64-bit",
                        "WindowsCaption": "Windows 11 Pro",
                        "WindowsVersion": "10.0.26100",
                        "WindowsBuild": "26100",
                        "LastBootUpTime": "2026-07-19T10:00:00Z",
                        "MachineGuid": raw_guid,
                    },
                )
            }
        )

        first = MachineContextCollector(source)()
        second = MachineContextCollector(source)()

        self.assertEqual(first, second)
        self.assertEqual(len(first.machine_id_hash), 64)
        self.assertEqual(len(first.boot_id), 64)
        self.assertNotIn(raw_guid, str(first.to_dict()))

    def test_defender_monitor_collects_protections_exclusions_and_scan_summary(self) -> None:
        powershell = _FakeSource(
            {
                "defender_status": _ok(
                    "defender_status",
                    {
                        "AntivirusEnabled": True,
                        "RealTimeProtectionEnabled": True,
                        "BehaviorMonitorEnabled": True,
                        "IsTamperProtected": True,
                        "TamperProtectionSource": "ATP",
                        "QuickScanAge": 1,
                        "QuickScanStartTime": "2026-07-18T12:00:00Z",
                        "AntivirusSignatureLastUpdated": "2026-07-19T11:00:00Z",
                    },
                ),
                "defender_preferences": _ok(
                    "defender_preferences",
                    {
                        "MAPSReporting": 2,
                        "DisableBlockAtFirstSeen": False,
                        "SubmitSamplesConsent": 1,
                        "ExclusionPath": [r"C:\Lab\Cache", r"c:\lab\cache", r"C:\Lab\Tools"],
                        "ExclusionExtension": [".TMP", ".tmp"],
                        "ExclusionProcess": "fixture.exe",
                    },
                ),
            }
        )
        registry = _FakeSource({})

        result = DefenderMonitor().collect(_context(powershell, registry))
        settings = {item.setting_id: item for item in result.settings}

        self.assertEqual(result.coverage.status, "Collected")
        for setting_id in (
            "defender.antivirus_enabled",
            "defender.real_time_protection",
            "defender.behavior_monitoring",
            "defender.cloud_protection",
            "defender.tamper_protection",
        ):
            self.assertEqual(settings[setting_id].state, SettingState.ENABLED)
        self.assertEqual(settings["defender.exclusions.paths"].value, [r"C:\Lab\Cache", r"C:\Lab\Tools"])
        self.assertEqual(settings["defender.exclusions.extensions"].value, [".TMP"])
        self.assertEqual(settings["defender.exclusions.processes"].value, ["fixture.exe"])
        self.assertEqual(settings["defender.scan_history"].value["QuickScanAge"], 1)

    def test_defender_partial_source_failure_is_explicit_not_disabled(self) -> None:
        powershell = _FakeSource(
            {
                "defender_status": SourceResult(
                    "fake:defender_status",
                    SourceStatus.PERMISSION_LIMITED,
                    detail="Access is denied.",
                    error_code=5,
                ),
                "defender_preferences": _ok(
                    "defender_preferences",
                    {
                        "MAPSReporting": 1,
                        "DisableBlockAtFirstSeen": False,
                        "ExclusionPath": [],
                        "ExclusionExtension": [],
                        "ExclusionProcess": [],
                    },
                ),
            }
        )

        result = DefenderMonitor().collect(_context(powershell, _FakeSource({})))
        settings = {item.setting_id: item for item in result.settings}

        self.assertEqual(result.coverage.status, "Partial")
        self.assertEqual(settings["defender.real_time_protection"].state, SettingState.UNAVAILABLE)
        self.assertIsNone(settings["defender.real_time_protection"].value)
        self.assertEqual(settings["defender.cloud_protection"].state, SettingState.ENABLED)
        self.assertEqual(
            settings["defender.real_time_protection"].metadata["source_status"],
            "Permission limited",
        )

    def test_cloud_protection_uses_maps_enrollment_not_block_at_first_seen(self) -> None:
        powershell = _FakeSource(
            {
                "defender_status": _ok("defender_status", {}),
                "defender_preferences": _ok(
                    "defender_preferences",
                    {
                        "MAPSReporting": 1,
                        "DisableBlockAtFirstSeen": True,
                        "SubmitSamplesConsent": 1,
                        "ExclusionPath": [],
                        "ExclusionExtension": [],
                        "ExclusionProcess": [],
                    },
                ),
            }
        )

        settings = {
            item.setting_id: item
            for item in DefenderMonitor().collect(_context(powershell, _FakeSource({}))).settings
        }

        self.assertEqual(settings["defender.cloud_protection"].state, SettingState.ENABLED)
        self.assertTrue(settings["defender.cloud_protection"].metadata["disable_block_at_first_seen"])

    def test_device_firewall_system_and_provider_monitors_normalize_fixtures(self) -> None:
        powershell = _FakeSource(
            {
                "device_guard": _ok(
                    "device_guard",
                    {
                        "VirtualizationBasedSecurityStatus": 2,
                        "SecurityServicesConfigured": [1, 2],
                        "SecurityServicesRunning": [2],
                    },
                ),
                "secure_boot": _ok("secure_boot", {"SecureBootEnabled": True}),
                "firewall_profiles": _ok(
                    "firewall_profiles",
                    [
                        {"Name": "Public", "Enabled": False},
                        {"Name": "Domain", "Enabled": True},
                        {"Name": "Private", "Enabled": True},
                    ],
                ),
                "exploit_protection": _ok(
                    "exploit_protection",
                    {"DEP": {"Enable": "ON"}, "ASLR": {"BottomUp": "ON"}},
                ),
                "antivirus_providers": _ok(
                    "antivirus_providers",
                    [
                        {"displayName": "Fixture AV B", "productState": "397568"},
                        {"displayName": "Fixture AV A", "productState": 397312},
                    ],
                ),
            }
        )
        registry = _FakeSource(
            {
                "hvci_enabled": _registry("hvci_enabled", 1),
                "lsa_run_as_ppl": _registry("lsa_run_as_ppl", 2),
                "lsa_run_as_ppl_boot": _registry("lsa_run_as_ppl_boot", found=False),
                "vbs_enabled": _registry("vbs_enabled", 1),
                "vulnerable_driver_blocklist": _registry("vulnerable_driver_blocklist", 1),
                "smartscreen_policy_enabled": _registry("smartscreen_policy_enabled", 1),
                "smartscreen_policy_level": _registry("smartscreen_policy_level", "Warn"),
                "smartscreen_shell": _registry("smartscreen_shell", "Off"),
                "fast_startup": _registry("fast_startup", 0),
            }
        )
        context = _context(powershell, registry)

        device = {item.setting_id: item for item in DeviceSecurityMonitor().collect(context).settings}
        firewall = {item.setting_id: item for item in FirewallMonitor().collect(context).settings}
        exploit = ExploitProtectionMonitor().collect(context).settings[0]
        smartscreen = SmartScreenMonitor().collect(context).settings[0]
        fast_startup = FastStartupMonitor().collect(context).settings[0]
        providers = InstalledAntivirusMonitor().collect(context).settings[0]

        for setting_id in (
            "device.memory_integrity",
            "device.virtualization_based_security",
            "device.secure_boot",
            "device.vulnerable_driver_blocklist",
        ):
            self.assertEqual(device[setting_id].state, SettingState.ENABLED)
        self.assertEqual(device["device.lsa_protection"].state, SettingState.CONFIGURED)
        self.assertIsNone(device["device.lsa_protection"].value["running"])
        self.assertEqual(
            device["device.virtualization_based_security"].value,
            {"configured": True, "running": True, "runtime_status": 2},
        )
        self.assertEqual(firewall["firewall.domain"].state, SettingState.ENABLED)
        self.assertEqual(firewall["firewall.private"].state, SettingState.ENABLED)
        self.assertEqual(firewall["firewall.public"].state, SettingState.DISABLED)
        self.assertEqual(exploit.state, SettingState.CONFIGURED)
        self.assertEqual(len(exploit.metadata["configuration_hash"]), 64)
        self.assertEqual(smartscreen.state, SettingState.ENABLED)
        self.assertTrue(smartscreen.metadata["managed_by_policy"])
        self.assertEqual(fast_startup.state, SettingState.DISABLED)
        self.assertEqual([item["display_name"] for item in providers.value], ["Fixture AV A", "Fixture AV B"])

    def test_vbs_enabled_but_not_running_is_preserved_as_configured_runtime_state(self) -> None:
        powershell = _FakeSource(
            {
                "device_guard": _ok(
                    "device_guard",
                    {
                        "VirtualizationBasedSecurityStatus": 1,
                        "SecurityServicesConfigured": [],
                        "SecurityServicesRunning": [],
                    },
                ),
                "secure_boot": _ok("secure_boot", {"SecureBootEnabled": True}),
            }
        )
        registry = _FakeSource(
            {
                "hvci_enabled": _registry("hvci_enabled", 0),
                "lsa_run_as_ppl": _registry("lsa_run_as_ppl", 1),
                "lsa_run_as_ppl_boot": _registry("lsa_run_as_ppl_boot", found=False),
                "vbs_enabled": _registry("vbs_enabled", 1),
                "vulnerable_driver_blocklist": _registry("vulnerable_driver_blocklist", 1),
            }
        )

        settings = {
            item.setting_id: item
            for item in DeviceSecurityMonitor().collect(_context(powershell, registry)).settings
        }
        vbs = settings["device.virtualization_based_security"]

        self.assertEqual(vbs.state, SettingState.CONFIGURED)
        self.assertEqual(vbs.value, {"configured": True, "running": False, "runtime_status": 1})
        self.assertEqual(vbs.metadata["runtime_status"], 1)

    def test_registry_only_vbs_disabled_policy_does_not_claim_runtime_state(self) -> None:
        powershell = _FakeSource(
            {
                "device_guard": SourceResult(
                    "fake:device_guard",
                    SourceStatus.UNAVAILABLE,
                    detail="Device Guard CIM unavailable",
                ),
                "secure_boot": _ok("secure_boot", {"SecureBootEnabled": True}),
            }
        )
        registry = _FakeSource(
            {
                "hvci_enabled": _registry("hvci_enabled", found=False),
                "lsa_run_as_ppl": _registry("lsa_run_as_ppl", found=False),
                "lsa_run_as_ppl_boot": _registry("lsa_run_as_ppl_boot", found=False),
                "vbs_enabled": _registry("vbs_enabled", 0),
                "vulnerable_driver_blocklist": _registry("vulnerable_driver_blocklist", found=False),
            }
        )

        settings = {
            item.setting_id: item
            for item in DeviceSecurityMonitor().collect(_context(powershell, registry)).settings
        }
        vbs = settings["device.virtualization_based_security"]

        self.assertEqual(vbs.state, SettingState.DISABLED)
        self.assertEqual(vbs.value, {"configured": False, "running": None, "runtime_status": None})

    def test_registry_only_hvci_configuration_does_not_claim_runtime_enabled(self) -> None:
        powershell = _FakeSource(
            {
                "device_guard": SourceResult(
                    "fake:device_guard",
                    SourceStatus.UNAVAILABLE,
                    detail="Device Guard CIM unavailable",
                ),
                "secure_boot": _ok("secure_boot", {"SecureBootEnabled": True}),
            }
        )
        registry = _FakeSource(
            {
                "hvci_enabled": _registry("hvci_enabled", 1),
                "lsa_run_as_ppl": _registry("lsa_run_as_ppl", found=False),
                "lsa_run_as_ppl_boot": _registry("lsa_run_as_ppl_boot", found=False),
                "vbs_enabled": _registry("vbs_enabled", found=False),
                "vulnerable_driver_blocklist": _registry("vulnerable_driver_blocklist", found=False),
            }
        )

        settings = {
            item.setting_id: item
            for item in DeviceSecurityMonitor().collect(_context(powershell, registry)).settings
        }
        hvci = settings["device.memory_integrity"]

        self.assertEqual(hvci.state, SettingState.CONFIGURED)
        self.assertEqual(hvci.value, {"configured": True, "running": None})

    def test_cancelled_monitor_does_not_query_later_sources(self) -> None:
        cancel = threading.Event()
        cancel.set()
        powershell = _FakeSource({})
        registry = _FakeSource({})

        result = DefenderMonitor().collect(_context(powershell, registry), cancel)

        self.assertEqual(powershell.calls, ["defender_status"])
        self.assertEqual(result.coverage.status, "Cancelled")
        self.assertTrue(all(item.state is SettingState.UNAVAILABLE for item in result.settings))

    def test_defender_exclusion_permission_placeholders_are_not_real_exclusions(self) -> None:
        sentinel = "N/A: Must be an administrator to view exclusions"
        powershell = _FakeSource(
            {
                "defender_status": _ok("defender_status", {}),
                "defender_preferences": _ok(
                    "defender_preferences",
                    {
                        "MAPSReporting": 1,
                        "ExclusionPath": sentinel,
                        "ExclusionExtension": sentinel,
                        "ExclusionProcess": sentinel,
                    },
                ),
            }
        )

        result = DefenderMonitor().collect(_context(powershell, _FakeSource({})))
        exclusions = [setting for setting in result.settings if setting.setting_id.startswith("defender.exclusions.")]

        self.assertEqual(result.coverage.status, "Partial")
        self.assertTrue(all(setting.state is SettingState.UNAVAILABLE for setting in exclusions))
        self.assertTrue(all(setting.value is None for setting in exclusions))

    def test_unrecognized_smartscreen_and_malformed_device_guard_values_stay_unknown(self) -> None:
        powershell = _FakeSource(
            {
                "device_guard": _ok(
                    "device_guard",
                    {
                        "VirtualizationBasedSecurityStatus": 2,
                        "SecurityServicesConfigured": ["not-a-number"],
                        "SecurityServicesRunning": ["not-a-number"],
                    },
                ),
                "secure_boot": _ok("secure_boot", {"SecureBootEnabled": True}),
            }
        )
        registry = _FakeSource(
            {
                "hvci_enabled": _registry("hvci_enabled", found=False),
                "lsa_run_as_ppl": _registry("lsa_run_as_ppl", found=False),
                "lsa_run_as_ppl_boot": _registry("lsa_run_as_ppl_boot", found=False),
                "vbs_enabled": _registry("vbs_enabled", found=False),
                "vulnerable_driver_blocklist": _registry("vulnerable_driver_blocklist", 1),
                "smartscreen_policy_enabled": _registry("smartscreen_policy_enabled", found=False),
                "smartscreen_policy_level": _registry("smartscreen_policy_level", found=False),
                "smartscreen_shell": _registry("smartscreen_shell", "FutureMode"),
            }
        )

        device = {item.setting_id: item for item in DeviceSecurityMonitor().collect(_context(powershell, registry)).settings}
        smartscreen = SmartScreenMonitor().collect(_context(powershell, registry)).settings[0]

        self.assertEqual(device["device.memory_integrity"].state, SettingState.UNKNOWN)
        self.assertEqual(smartscreen.state, SettingState.UNKNOWN)
        self.assertIsNone(smartscreen.value)


if __name__ == "__main__":
    unittest.main()
