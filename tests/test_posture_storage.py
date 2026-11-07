from __future__ import annotations

import json
import tempfile
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path

from ironshield.posture.models import MachineContext, PostureSetting, PostureSnapshot, ProviderCoverage, SettingState
from ironshield.posture.scoring import calculate_posture_score
from ironshield.posture.storage import GENESIS_HASH, PostureIntegrityError, PostureStorage


@dataclass(frozen=True)
class FakeSnapshot:
    snapshot_id: str
    collected_at: str
    settings: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "snapshot_id": self.snapshot_id,
            "collected_at": self.collected_at,
            "settings": self.settings,
        }

    @classmethod
    def from_dict(cls, value: dict[str, object]) -> "FakeSnapshot":
        return cls(str(value["snapshot_id"]), str(value["collected_at"]), dict(value["settings"]))


class PostureStorageTests(unittest.TestCase):
    def test_snapshot_is_content_addressed_immutable_and_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            snapshot = FakeSnapshot("snapshot-1", "2026-07-19T20:00:00+00:00", {"secure_boot": True})

            first = store.store_snapshot(snapshot)
            second = store.store_snapshot(snapshot)

            self.assertEqual(first, second)
            self.assertEqual(len(store.list_snapshot_entries()), 1)
            self.assertEqual(store.load_snapshot("snapshot-1", FakeSnapshot), snapshot)
            object_path = store.objects_dir / first.object_hash[:2] / f"{first.object_hash}.json"
            self.assertTrue(object_path.is_file())
            self.assertTrue(store.validate_snapshot_index().valid)

            changed_same_id = FakeSnapshot("snapshot-1", snapshot.collected_at, {"secure_boot": False})
            with self.assertRaises(PostureIntegrityError):
                store.store_snapshot(changed_same_id)

    def test_initial_latest_and_compare_any_two_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            first = FakeSnapshot("one", "2026-07-19T20:00:00+00:00", {"secure_boot": True})
            second = FakeSnapshot("two", "2026-07-19T21:00:00+00:00", {"secure_boot": False})
            store.store_snapshot(first)
            store.store_snapshot(second)

            self.assertEqual(store.initial_snapshot(FakeSnapshot), first)
            self.assertEqual(store.latest_snapshot(FakeSnapshot), second)
            self.assertEqual(
                [item.snapshot_id for item in store.list_snapshots(newest_first=True, model_type=FakeSnapshot)],
                ["two", "one"],
            )

    def test_compare_any_two_uses_immutable_snapshot_objects(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            machine = MachineContext("HOST", "machine", "AMD64", "Windows 11", "10.0", "26100", "boot")

            def snapshot(timestamp: str, enabled: bool) -> PostureSnapshot:
                setting = PostureSetting.create(
                    "device.secure_boot",
                    "Platform Security",
                    "Secure Boot",
                    SettingState.ENABLED if enabled else SettingState.DISABLED,
                    enabled,
                    "Firmware API",
                )
                score = calculate_posture_score([setting])
                return PostureSnapshot.create(
                    machine,
                    [setting],
                    [ProviderCoverage("secure-boot", "Collected", collected_at=timestamp)],
                    score.score,
                    score.coverage_percent,
                    score.known_weight,
                    score.applicable_weight,
                    score.deductions,
                    collected_at=timestamp,
                )

            before = snapshot("2026-07-19T20:00:00+00:00", True)
            after = snapshot("2026-07-19T21:00:00+00:00", False)
            store.store_snapshot(before)
            store.store_snapshot(after)

            changes = store.compare_snapshots(before.snapshot_id, after.snapshot_id)

            self.assertEqual(len(changes), 1)
            self.assertEqual(changes[0].setting_id, "device.secure_boot")
            self.assertEqual(changes[0].snapshot_before_id, before.snapshot_id)
            self.assertEqual(changes[0].snapshot_after_id, after.snapshot_id)

    def test_large_configuration_values_are_content_deduplicated_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            machine = MachineContext("HOST", "machine", "AMD64", "Windows 11", "10.0", "26100", "boot")
            large_value = {"mitigations": {f"Control{index}": "ON" for index in range(400)}}
            setting = PostureSetting.create(
                "system.exploit_protection",
                "Windows Exploit Protection",
                "System mitigations",
                SettingState.CONFIGURED,
                large_value,
                "fixture",
            )

            snapshots = [
                PostureSnapshot.create(
                    machine,
                    [setting],
                    [ProviderCoverage("exploit", "Collected", collected_at=timestamp)],
                    0,
                    0,
                    0,
                    119,
                    collected_at=timestamp,
                )
                for timestamp in ("2026-07-19T20:00:00+00:00", "2026-07-19T21:00:00+00:00")
            ]

            entries = [store.store_snapshot(snapshot) for snapshot in snapshots]

            value_files = list(store.values_dir.rglob("*.json"))
            self.assertEqual(len(value_files), 1)
            for entry in entries:
                object_path = store.objects_dir / entry.object_hash[:2] / f"{entry.object_hash}.json"
                self.assertNotIn("Control399", object_path.read_text(encoding="utf-8"))
            self.assertEqual(store.load_snapshot(snapshots[1].snapshot_id), snapshots[1])

    def test_hash_chained_audit_is_idempotent_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            one = {"audit_id": "audit-1", "old_value": True, "new_value": False}
            two = {"audit_id": "audit-2", "old_value": False, "new_value": True}

            first = store.append_audit_entry(one)
            duplicate = store.append_audit_entry(one)
            second = store.append_audit_entry(two)

            self.assertEqual(first, duplicate)
            self.assertEqual(second.previous_hash, first.record_hash)
            validation = store.validate_audit_chain()
            self.assertTrue(validation.valid)
            self.assertEqual(validation.record_count, 2)
            self.assertNotEqual(validation.tail_hash, GENESIS_HASH)
            self.assertTrue(store.validate_audit_tail(validation.tail_hash, 2).valid)

            lines = store.audit_path.read_text(encoding="utf-8").splitlines()
            payload = json.loads(lines[0])
            payload["entry"]["new_value"] = "tampered"
            lines[0] = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            store.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            invalid = store.validate_audit_chain()
            self.assertFalse(invalid.valid)
            self.assertIn("hash", invalid.error.casefold())

    def test_truncated_jsonl_tail_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            store.snapshot_index_path.parent.mkdir(parents=True, exist_ok=True)
            store.snapshot_index_path.write_text('{"schema":"broken"}', encoding="utf-8")

            validation = store.validate_snapshot_index()
            self.assertFalse(validation.valid)
            self.assertIn("truncated", validation.error.casefold())

    def test_audit_tail_checkpoint_detects_valid_prefix_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            store.append_audit_entry({"audit_id": "audit-1", "value": 1})
            store.append_audit_entry({"audit_id": "audit-2", "value": 2})
            first_line = store.audit_path.read_bytes().splitlines(keepends=True)[0]
            store.audit_path.write_bytes(first_line)

            validation = store.validate_audit_chain()

            self.assertFalse(validation.valid)
            self.assertIn("truncated", validation.error.casefold())

    def test_truncated_audit_tail_preserves_prefix_and_quarantines_before_append(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            store.append_audit_entry({"audit_id": "audit-1", "value": 1})
            store.append_audit_entry({"audit_id": "audit-2", "value": 2})
            validated_prefix = store.audit_path.read_bytes()
            fragment = b'{"schema":"partial"'
            with store.audit_path.open("ab") as handle:
                handle.write(fragment)

            records = store.iter_audit_records()
            validation = store.validate_audit_chain()

            self.assertEqual([record.entry_id for record in records], ["audit-1", "audit-2"])
            self.assertFalse(validation.valid)
            self.assertIn("truncated tail", validation.error.casefold())
            store.append_audit_entry({"audit_id": "audit-3", "value": 3})

            recovered = store.audit_path.read_bytes()
            self.assertTrue(recovered.startswith(validated_prefix))
            self.assertEqual(recovered.splitlines(keepends=True)[:2], validated_prefix.splitlines(keepends=True))
            fragments = list((store.root / "audit-tail-fragments").glob("*.part"))
            self.assertEqual(len(fragments), 1)
            self.assertEqual(fragments[0].read_bytes(), fragment)
            self.assertTrue(store.validate_audit_chain().valid)
            self.assertEqual(
                [record.entry_id for record in store.iter_audit_records()],
                ["audit-1", "audit-2", "audit-3"],
            )

    def test_corrupt_content_object_is_preserved_and_repaired_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            snapshot = FakeSnapshot("one", "2026-07-19T20:00:00+00:00", {"value": 1})
            entry = store.store_snapshot(snapshot)
            object_path = store.objects_dir / entry.object_hash[:2] / f"{entry.object_hash}.json"
            object_path.write_bytes(b'{"short":')

            duplicate = store.store_snapshot(snapshot)

            self.assertEqual(duplicate, entry)
            self.assertEqual(store.load_snapshot(snapshot.snapshot_id, FakeSnapshot), snapshot)
            corrupt_files = list(object_path.parent.glob(f"{object_path.name}.corrupt-*"))
            self.assertEqual(len(corrupt_files), 1)
            self.assertEqual(corrupt_files[0].read_bytes(), b'{"short":')

    def test_snapshot_checkpoint_detects_complete_suffix_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            store.store_snapshot(FakeSnapshot("one", "2026-07-19T20:00:00+00:00", {"value": 1}))
            store.store_snapshot(FakeSnapshot("two", "2026-07-19T21:00:00+00:00", {"value": 2}))
            first_line = store.snapshot_index_path.read_bytes().splitlines(keepends=True)[0]
            store.snapshot_index_path.write_bytes(first_line)

            validation = store.validate_snapshot_index()

            self.assertFalse(validation.valid)
            self.assertIn("truncated", validation.error.casefold())

    def test_two_store_instances_serialize_concurrent_audit_writers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            stores = (PostureStorage(root), PostureStorage(root))
            start = threading.Barrier(2)
            errors: list[Exception] = []

            def write(index: int) -> None:
                try:
                    start.wait()
                    stores[index].append_audit_entry({"audit_id": f"audit-{index}", "new_value": index})
                except Exception as exc:  # pragma: no cover - asserted below
                    errors.append(exc)

            threads = [threading.Thread(target=write, args=(index,)) for index in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(5)

            self.assertFalse(errors)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            records = stores[0].iter_audit_records()
            self.assertEqual({record.entry_id for record in records}, {"audit-0", "audit-1"})
            self.assertTrue(stores[1].validate_audit_chain().valid)

    def test_recovery_journal_finishes_snapshot_and_audit_after_interrupted_commit(self) -> None:
        class FailingOnceStore(PostureStorage):
            def __init__(self, root: Path) -> None:
                super().__init__(root)
                self.failed = False

            def _append_audit_payload_unlocked(self, entry_payload, *, entry_id=None):
                if not self.failed:
                    self.failed = True
                    raise OSError("simulated audit write interruption")
                return super()._append_audit_payload_unlocked(entry_payload, entry_id=entry_id)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            snapshot = FakeSnapshot("snapshot-1", "2026-07-19T20:00:00+00:00", {"secure_boot": False})
            failing = FailingOnceStore(root)

            with self.assertRaises(OSError):
                failing.commit_collection(snapshot, ({"audit_id": "audit-1", "new_value": False},))
            self.assertTrue(failing.pending_commit_path.exists())

            recovered = PostureStorage(root)
            self.assertEqual(recovered.latest_snapshot(FakeSnapshot), snapshot)
            self.assertEqual([record.entry_id for record in recovered.iter_audit_records()], ["audit-1"])
            self.assertFalse(recovered.pending_commit_path.exists())

    def test_snapshot_index_is_bound_to_snapshot_identity_and_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = PostureStorage(Path(temp_dir))
            store.store_snapshot(FakeSnapshot("one", "2026-07-19T20:00:00+00:00", {"value": 1}))
            store.store_snapshot(FakeSnapshot("two", "2026-07-19T21:00:00+00:00", {"value": 2}))
            lines = store.snapshot_index_path.read_text(encoding="utf-8").splitlines()
            values = [json.loads(line) for line in lines]
            values[0]["object_hash"], values[1]["object_hash"] = values[1]["object_hash"], values[0]["object_hash"]
            store.snapshot_index_path.write_text(
                "".join(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n" for value in values),
                encoding="utf-8",
            )

            validation = store.validate_snapshot_index()

            self.assertFalse(validation.valid)
            self.assertIn("points to object", validation.error)


if __name__ == "__main__":
    unittest.main()
