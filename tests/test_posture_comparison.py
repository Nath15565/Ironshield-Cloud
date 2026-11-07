from __future__ import annotations

import unittest

from ironshield.posture.comparison import compare_snapshots, compare_with_last_known
from ironshield.posture.models import (
    ChangeDirection,
    ChangeType,
    MachineContext,
    PostureSetting,
    PostureSeverity,
    PostureSnapshot,
    ProviderCoverage,
    SettingState,
)


class PostureComparisonTests(unittest.TestCase):
    def test_added_removed_modified_and_unknown_are_explicit(self) -> None:
        older = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting("system.smartscreen", SettingState.ENABLED, True),
            _setting("old.setting", SettingState.CONFIGURED, "old"),
        ])
        newer = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting("system.smartscreen", SettingState.UNKNOWN, None),
            _setting("new.setting", SettingState.CONFIGURED, "new"),
        ])
        changes = compare_snapshots(older, newer)
        by_id = {item.setting_id: item for item in changes}
        self.assertEqual(by_id["old.setting"].change_type, ChangeType.REMOVED)
        self.assertEqual(by_id["new.setting"].change_type, ChangeType.ADDED)
        self.assertEqual(by_id["system.smartscreen"].change_type, ChangeType.UNKNOWN)
        self.assertEqual(by_id["system.smartscreen"].direction, ChangeDirection.COVERAGE)
        self.assertEqual(by_id["system.smartscreen"].severity, PostureSeverity.INFORMATIONAL)

    def test_exclusion_order_and_case_do_not_drift_but_real_addition_does(self) -> None:
        older = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting("defender.exclusions.paths", SettingState.CONFIGURED, [r"C:\Program Files\Tool", r"C:\Temp"]),
        ])
        reordered = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting("defender.exclusions.paths", SettingState.CONFIGURED, ["c:\\temp\\", r"c:\program files\tool"]),
        ])
        self.assertEqual(compare_snapshots(older, reordered), [])

        added = _snapshot("2026-07-19T14:00:00+00:00", [
            _setting("defender.exclusions.paths", SettingState.CONFIGURED, [r"C:\Temp", r"C:\Program Files\Tool", r"C:\Users\Example\Downloads"]),
        ])
        changes = compare_snapshots(older, added)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].change_type, ChangeType.SET_MEMBER_ADDED)
        self.assertEqual(changes[0].severity, PostureSeverity.HIGH)
        self.assertEqual(changes[0].direction, ChangeDirection.DEGRADATION)

    def test_stable_change_id_and_reverse_values(self) -> None:
        older = _snapshot("2026-07-19T12:00:00+00:00", [_setting("device.secure_boot", SettingState.ENABLED, True)])
        newer = _snapshot("2026-07-19T13:00:00+00:00", [_setting("device.secure_boot", SettingState.DISABLED, False)])
        first = compare_snapshots(older, newer)[0]
        second = compare_snapshots(older, newer)[0]
        reverse = compare_snapshots(newer, older)[0]
        self.assertEqual(first.change_id, second.change_id)
        self.assertEqual((first.old_value, first.new_value), (True, False))
        self.assertEqual((reverse.old_value, reverse.new_value), (False, True))
        self.assertEqual(reverse.direction, ChangeDirection.IMPROVEMENT)

    def test_vbs_running_to_enabled_but_not_running_is_high_degradation(self) -> None:
        older = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.ENABLED,
                {"configured": True, "running": True, "runtime_status": 2},
            ),
        ])
        newer = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.CONFIGURED,
                {"configured": True, "running": False, "runtime_status": 1},
            ),
        ])

        changes = compare_snapshots(older, newer)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].severity, PostureSeverity.HIGH)
        self.assertEqual(changes[0].direction, ChangeDirection.DEGRADATION)
        self.assertIn("no longer running", changes[0].explanation)

    def test_legacy_boolean_vbs_matches_equivalent_runtime_value(self) -> None:
        legacy = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting("device.virtualization_based_security", SettingState.ENABLED, True),
        ])
        runtime = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.ENABLED,
                {"configured": True, "running": True, "runtime_status": 2},
            ),
        ])

        self.assertEqual(compare_snapshots(legacy, runtime), [])

    def test_legacy_vbs_true_to_status_one_is_coverage_not_runtime_loss(self) -> None:
        legacy = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting("device.virtualization_based_security", SettingState.ENABLED, True),
        ])
        configured = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.CONFIGURED,
                {"configured": True, "running": False, "runtime_status": 1},
            ),
        ])

        changes = compare_snapshots(legacy, configured)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].severity, PostureSeverity.INFORMATIONAL)
        self.assertEqual(changes[0].direction, ChangeDirection.COVERAGE)

    def test_legacy_vbs_before_coverage_gap_does_not_become_runtime_baseline(self) -> None:
        legacy = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting("device.virtualization_based_security", SettingState.ENABLED, True),
        ])
        configured_only = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.CONFIGURED,
                {"configured": True, "running": None, "runtime_status": None},
            ),
        ])
        running = _snapshot("2026-07-19T14:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.ENABLED,
                {"configured": True, "running": True, "runtime_status": 2},
            ),
        ])

        changes = compare_with_last_known([legacy, configured_only], running)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].snapshot_before_id, configured_only.snapshot_id)
        self.assertEqual(changes[0].severity, PostureSeverity.INFORMATIONAL)
        self.assertEqual(changes[0].direction, ChangeDirection.COVERAGE)

    def test_registry_only_vbs_coverage_cannot_mask_later_runtime_loss(self) -> None:
        running = _snapshot("2026-07-19T12:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.ENABLED,
                {"configured": True, "running": True, "runtime_status": 2},
            ),
        ])
        configured_only = _snapshot("2026-07-19T13:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.CONFIGURED,
                {"configured": True, "running": None, "runtime_status": None},
            ),
        ])
        not_running = _snapshot("2026-07-19T14:00:00+00:00", [
            _setting(
                "device.virtualization_based_security",
                SettingState.CONFIGURED,
                {"configured": True, "running": False, "runtime_status": 1},
            ),
        ])

        changes = compare_with_last_known([running, configured_only], not_running)

        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].snapshot_before_id, running.snapshot_id)
        self.assertEqual(changes[0].severity, PostureSeverity.HIGH)
        self.assertEqual(changes[0].direction, ChangeDirection.DEGRADATION)


def _setting(setting_id: str, state: SettingState, value) -> PostureSetting:
    return PostureSetting.create(setting_id, setting_id.split(".")[0].title(), setting_id, state, value, "fixture")


def _snapshot(timestamp: str, settings: list[PostureSetting]) -> PostureSnapshot:
    machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows", "10", "26200", "boot-1")
    return PostureSnapshot.create(machine, settings, [ProviderCoverage("fixture", "Collected", collected_at=timestamp)], 100, 100, 1, 1, collected_at=timestamp)


if __name__ == "__main__":
    unittest.main()
