from __future__ import annotations

import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ironshield.posture.contracts import PostureCollectionCancelled, PostureSettingDefinition
from ironshield.posture.models import (
    MachineContext,
    MonitorResult,
    PostureSeverity,
    PostureSetting,
    SettingState,
)
from ironshield.posture.service import PostureService
from ironshield.posture.storage import PostureStorage


MACHINE = MachineContext(
    machine_name="HOST",
    machine_id_hash="machine-hash",
    architecture="AMD64",
    windows_caption="Windows 11 Pro",
    windows_version="10.0",
    windows_build="26100",
    boot_id="boot-1",
)


def _setting(enabled: bool) -> PostureSetting:
    return PostureSetting.create(
        "device.secure_boot",
        "Platform Security",
        "Secure Boot",
        SettingState.ENABLED if enabled else SettingState.DISABLED,
        enabled,
        "Firmware API",
        monitor_id="secure-boot",
    )


class FakeMonitor:
    def __init__(
        self,
        monitor_id: str,
        settings: list[PostureSetting] | None = None,
        error: Exception | None = None,
        status: str = "Collected",
        setting_definitions: tuple[PostureSettingDefinition, ...] = (),
    ) -> None:
        self.monitor_id = monitor_id
        self.settings = settings or []
        self.error = error
        self.status = status
        self.setting_definitions = setting_definitions
        self.calls = 0

    def collect(self, _context: object, _cancel_event: object | None = None) -> MonitorResult:
        self.calls += 1
        if self.error:
            raise self.error
        return MonitorResult.create(self.monitor_id, self.settings, self.status, sources=("fixture",))


class PostureServiceTests(unittest.TestCase):
    def test_partial_failure_is_deterministic_and_still_persists_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            clock = lambda: datetime(2026, 7, 19, 20, 0, tzinfo=timezone.utc)
            good = FakeMonitor("z-good", [_setting(True)])
            failed = FakeMonitor(
                "a-failed",
                error=PermissionError("access denied"),
                setting_definitions=(
                    PostureSettingDefinition("defender.real_time_protection", "Microsoft Defender", "Real-time protection"),
                ),
            )

            service = PostureService([good, failed], store, lambda: MACHINE, clock=clock)
            result = service.collect()

            self.assertIn("a-failed: PermissionError: access denied", result.collection_warnings)
            by_id = result.snapshot.setting_map
            self.assertEqual(by_id["device.secure_boot"].state, SettingState.ENABLED)
            self.assertEqual(by_id["defender.real_time_protection"].state, SettingState.UNAVAILABLE)
            self.assertTrue(by_id["defender.real_time_protection"].metadata["coverage_gap"])
            self.assertEqual(result.snapshot.provider_statuses[0].monitor_id, "a-failed")
            self.assertEqual(result.snapshot.provider_statuses[0].status, "Failed")
            self.assertFalse(result.complete)
            self.assertFalse(result.snapshot.complete)
            self.assertFalse(result.snapshot.cancelled)
            self.assertIsNotNone(store.latest_snapshot())
            self.assertEqual(good.calls, 1)
            self.assertEqual(failed.calls, 1)

    def test_latest_comparison_commits_audit_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            moments = iter(
                [
                    datetime(2026, 7, 19, 20, 0, tzinfo=timezone.utc),
                    datetime(2026, 7, 19, 21, 0, tzinfo=timezone.utc),
                ]
            )
            monitor = FakeMonitor("secure-boot", [_setting(True)])
            service = PostureService([monitor], store, lambda: MACHINE, clock=lambda: next(moments))

            first = service.collect()
            monitor.settings = [_setting(False)]
            second = service.collect()

            self.assertEqual(first.changes, ())
            self.assertEqual(len(second.changes), 1)
            self.assertEqual(second.changes[0].setting_id, "device.secure_boot")
            self.assertEqual(len(second.audit_entries), 1)
            self.assertEqual(second.audit_entries[0].audit_id, second.changes[0].change_id)
            self.assertEqual(len(store.iter_audit_records()), 1)
            # A repeated append of the same authoritative entry is a no-op.
            store.append_audit_entry(second.audit_entries[0])
            self.assertEqual(len(store.iter_audit_records()), 1)
            self.assertEqual(len(store.list_snapshot_entries()), 2)

    def test_cancellation_prevents_collection_and_loop_is_interruptible(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            monitor = FakeMonitor("monitor", [_setting(True)])
            service = PostureService([monitor], store, lambda: MACHINE)
            cancelled = threading.Event()
            cancelled.set()

            with self.assertRaises(PostureCollectionCancelled):
                service.collect(cancelled)
            self.assertEqual(monitor.calls, 0)

            stop = threading.Event()
            observed: list[object] = []
            service.run_loop(60, stop, on_result=lambda value: (observed.append(value), stop.set()))
            self.assertEqual(len(observed), 1)
            self.assertEqual(monitor.calls, 1)

    def test_cancelled_monitor_stops_later_monitors_and_marks_partial_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            cancelled_monitor = FakeMonitor("a-cancelled", status="Cancelled")
            later_monitor = FakeMonitor("z-later", [_setting(True)])
            service = PostureService([later_monitor, cancelled_monitor], store, lambda: MACHINE)

            result = service.collect()

            self.assertEqual(cancelled_monitor.calls, 1)
            self.assertEqual(later_monitor.calls, 0)
            self.assertTrue(any("cancel" in warning.casefold() for warning in result.collection_warnings))
            self.assertFalse(result.complete)
            self.assertTrue(result.cancelled)
            self.assertFalse(result.snapshot.complete)
            self.assertTrue(result.snapshot.cancelled)
            self.assertIsNotNone(store.latest_snapshot())

    def test_coverage_gap_cannot_mask_last_known_secure_boot_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            moments = iter(
                [
                    datetime(2026, 7, 19, 20, 0, tzinfo=timezone.utc),
                    datetime(2026, 7, 19, 21, 0, tzinfo=timezone.utc),
                    datetime(2026, 7, 19, 22, 0, tzinfo=timezone.utc),
                ]
            )
            monitor = FakeMonitor("secure-boot", [_setting(True)])
            service = PostureService([monitor], store, lambda: MACHINE, clock=lambda: next(moments))

            known_good = service.collect()
            monitor.settings = []
            monitor.status = "Cancelled"
            gap = service.collect()
            monitor.settings = [_setting(False)]
            monitor.status = "Collected"
            degraded = service.collect()

            self.assertTrue(gap.cancelled)
            secure_boot = [change for change in degraded.changes if change.setting_id == "device.secure_boot"]
            self.assertEqual(len(secure_boot), 1)
            self.assertEqual(secure_boot[0].severity, PostureSeverity.CRITICAL)
            self.assertEqual(secure_boot[0].snapshot_before_id, known_good.snapshot.snapshot_id)


if __name__ == "__main__":
    unittest.main()
