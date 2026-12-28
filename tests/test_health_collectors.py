from __future__ import annotations

import json
import unittest
from pathlib import Path

from ironshield.posture.contracts import CollectionContext
from ironshield.posture.models import MachineContext, SettingState
from ironshield.posture.monitors import (
    DefenderMonitor,
    DeviceConfigurationMonitor,
    WindowsMaintenanceMonitor,
)
from ironshield.posture.windows_sources import SourceResult, SourceStatus


FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "health_collectors"
COLLECTED_AT = "2026-07-28T12:30:00+00:00"


class _FixtureSource:
    def __init__(self, fixture: dict) -> None:
        self.fixture = fixture
        self.calls: list[str] = []

    def query(self, query_id: str, cancel_event=None) -> SourceResult:
        self.calls.append(query_id)
        raw = self.fixture["sources"][query_id]
        return SourceResult(
            source=f"fixture:{query_id}",
            status=SourceStatus(raw["status"]),
            data=raw.get("data"),
            detail=str(raw.get("detail", "sanitized fixture")),
            error_code=raw.get("error_code"),
        )


def _fixture(name: str) -> dict:
    return json.loads((FIXTURE_ROOT / f"{name}.json").read_text(encoding="utf-8"))


def _context(powershell, registry) -> CollectionContext:
    return CollectionContext(
        COLLECTED_AT,
        MachineContext(
            machine_name="LAB-ENDPOINT",
            machine_id_hash="a" * 64,
            architecture="64-bit",
            windows_caption="Windows 11 Pro",
            windows_version="10.0.26100",
            windows_build="26100",
            boot_id="b" * 64,
            boot_time="2026-07-28T10:00:00Z",
        ),
        powershell,
        registry,
    )


class HealthCollectorFixtureTests(unittest.TestCase):
    def test_enabled_fixture_collects_all_new_controls(self) -> None:
        fixture = _fixture("enabled")
        powershell = _FixtureSource(fixture)
        registry = _FixtureSource(fixture)
        context = _context(powershell, registry)

        defender = {
            item.setting_id: item
            for item in DefenderMonitor().collect(context).settings
        }
        maintenance = {
            item.setting_id: item
            for item in WindowsMaintenanceMonitor().collect(context).settings
        }
        device = {
            item.setting_id: item
            for item in DeviceConfigurationMonitor().collect(context).settings
        }

        self.assertEqual(
            defender["defender.controlled_folder_access"].state,
            SettingState.ENABLED,
        )
        self.assertEqual(
            defender["defender.security_intelligence"].value["version"],
            "1.2.345.0",
        )
        self.assertEqual(
            maintenance["maintenance.windows_update"].value["pending_count"],
            0,
        )
        self.assertEqual(
            maintenance["maintenance.pending_restart"].value,
            False,
        )
        self.assertEqual(
            device["device.os_volume_encryption"].state,
            SettingState.ENABLED,
        )
        self.assertEqual(device["system.uac"].state, SettingState.ENABLED)

    def test_disabled_fixture_remains_explicitly_disabled(self) -> None:
        fixture = _fixture("disabled")
        powershell = _FixtureSource(fixture)
        registry = _FixtureSource(fixture)
        context = _context(powershell, registry)

        defender = {
            item.setting_id: item
            for item in DefenderMonitor().collect(context).settings
        }
        maintenance = {
            item.setting_id: item
            for item in WindowsMaintenanceMonitor().collect(context).settings
        }
        device = {
            item.setting_id: item
            for item in DeviceConfigurationMonitor().collect(context).settings
        }

        self.assertEqual(
            defender["defender.controlled_folder_access"].state,
            SettingState.DISABLED,
        )
        self.assertTrue(maintenance["maintenance.pending_restart"].value)
        self.assertEqual(
            device["device.os_volume_encryption"].state,
            SettingState.DISABLED,
        )
        self.assertEqual(device["system.uac"].state, SettingState.DISABLED)

    def test_unsupported_permission_timeout_and_malformed_never_become_disabled(self) -> None:
        for name in ("unsupported", "permission_limited", "timed_out"):
            with self.subTest(name=name):
                fixture = _fixture(name)
                powershell = _FixtureSource(fixture)
                registry = _FixtureSource(fixture)
                context = _context(powershell, registry)
                defender = {
                    item.setting_id: item
                    for item in DefenderMonitor().collect(context).settings
                }
                settings = (
                    (
                        defender["defender.controlled_folder_access"],
                        defender["defender.security_intelligence"],
                    )
                    + WindowsMaintenanceMonitor().collect(context).settings
                    + DeviceConfigurationMonitor().collect(context).settings
                )
                self.assertTrue(
                    all(
                        item.state
                        in {
                            SettingState.UNKNOWN,
                            SettingState.UNAVAILABLE,
                            SettingState.NOT_APPLICABLE,
                        }
                        for item in settings
                    )
                )

        fixture = _fixture("malformed")
        context = _context(_FixtureSource(fixture), _FixtureSource(fixture))
        defender = {
            item.setting_id: item
            for item in DefenderMonitor().collect(context).settings
        }
        settings = (
            (
                defender["defender.controlled_folder_access"],
                defender["defender.security_intelligence"],
            )
            + WindowsMaintenanceMonitor().collect(context).settings
            + DeviceConfigurationMonitor().collect(context).settings
        )
        self.assertTrue(
            all(
                item.state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}
                for item in settings
            )
        )

    def test_not_applicable_encryption_is_not_scored_as_disabled(self) -> None:
        fixture = _fixture("not_applicable")
        context = _context(_FixtureSource(fixture), _FixtureSource(fixture))
        settings = {
            item.setting_id: item
            for item in DeviceConfigurationMonitor().collect(context).settings
        }
        encryption = settings["device.os_volume_encryption"]
        self.assertEqual(encryption.state, SettingState.NOT_APPLICABLE)
        self.assertFalse(encryption.applicable)
        self.assertEqual(settings["system.uac"].state, SettingState.UNKNOWN)

    def test_health_collector_fixtures_are_sanitized(self) -> None:
        combined = "\n".join(
            path.read_text(encoding="utf-8")
            for path in sorted(FIXTURE_ROOT.glob("*.json"))
        ).casefold()
        self.assertNotRegex(combined, r"[\\/]users[\\/]")
        for marker in (
            "password",
            "bearer ",
            "api_key",
            "secret=",
        ):
            self.assertNotIn(marker, combined)


if __name__ == "__main__":
    unittest.main()
