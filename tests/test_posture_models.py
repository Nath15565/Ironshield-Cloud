from __future__ import annotations

import unittest

from ironshield.posture.canonical import canonical_hash, canonical_json
from ironshield.posture.models import (
    MachineContext,
    PostureSetting,
    PostureSnapshot,
    ProviderCoverage,
    SettingState,
)


class PostureModelTests(unittest.TestCase):
    def test_canonical_json_and_hash_ignore_mapping_and_set_order(self) -> None:
        left = {"b": {"z", "a"}, "a": {"two": 2, "one": 1}}
        right = {"a": {"one": 1, "two": 2}, "b": {"a", "z"}}
        self.assertEqual(canonical_json(left), canonical_json(right))
        self.assertEqual(canonical_hash(left), canonical_hash(right))

    def test_setting_deep_immutability_returns_fresh_nested_value(self) -> None:
        source = {"profiles": [{"name": "Domain", "enabled": True}]}
        setting = PostureSetting.create("firewall.config", "Firewall", "Profiles", SettingState.CONFIGURED, source, "fixture")
        source["profiles"][0]["enabled"] = False
        value = setting.value
        value["profiles"][0]["enabled"] = False
        self.assertTrue(setting.value["profiles"][0]["enabled"])

    def test_snapshot_round_trip_preserves_utc_machine_boot_and_hash(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26200", "boot-1", "2026-07-19T12:00:00+00:00")
        setting = PostureSetting.create("device.secure_boot", "Device Security", "Secure Boot", SettingState.ENABLED, True, "fixture")
        snapshot = PostureSnapshot.create(
            machine,
            [setting],
            [ProviderCoverage("device", "Collected", sources=("fixture",), collected_at="2026-07-19T13:00:00+00:00")],
            100,
            100,
            15,
            15,
            collected_at="2026-07-19T13:00:00+00:00",
        )
        self.assertEqual(PostureSnapshot.from_dict(snapshot.to_dict()), snapshot)
        self.assertEqual(len(snapshot.snapshot_id), 64)
        self.assertEqual(snapshot.machine.boot_id, "boot-1")

    def test_snapshot_round_trip_preserves_incomplete_cancelled_state(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26200", "boot-1")
        snapshot = PostureSnapshot.create(
            machine,
            [],
            [ProviderCoverage("device", "Cancelled")],
            0,
            0,
            0,
            0,
            complete=False,
            cancelled=True,
            collected_at="2026-07-19T13:00:00+00:00",
        )

        restored = PostureSnapshot.from_dict(snapshot.to_dict())

        self.assertFalse(restored.complete)
        self.assertTrue(restored.cancelled)
        self.assertEqual(restored.snapshot_id, snapshot.snapshot_id)

    def test_snapshot_rejects_content_that_does_not_match_snapshot_id(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26200", "boot-1")
        snapshot = PostureSnapshot.create(machine, [], [], 100, 0, 0, 127, collected_at="2026-07-19T13:00:00+00:00")
        tampered = snapshot.to_dict()
        tampered["score"] = 0

        with self.assertRaisesRegex(ValueError, "immutable content"):
            PostureSnapshot.from_dict(tampered)

    def test_snapshot_hashes_the_same_normalized_score_it_serializes(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26200", "boot-1")
        snapshot = PostureSnapshot.create(machine, [], [], 101, 101, 0, 127, collected_at="2026-07-19T13:00:00+00:00")

        self.assertEqual(snapshot.score, 100)
        self.assertEqual(snapshot.coverage_percent, 100)
        self.assertEqual(PostureSnapshot.from_dict(snapshot.to_dict()), snapshot)


if __name__ == "__main__":
    unittest.main()
