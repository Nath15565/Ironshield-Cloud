from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, is_dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, TypeVar

from .canonical import canonical_value


SNAPSHOT_OBJECT_SCHEMA = "ironshield.posture.snapshot-object.v1"
SNAPSHOT_INDEX_SCHEMA = "ironshield.posture.snapshot-index.v1"
SNAPSHOT_CHECKPOINT_SCHEMA = "ironshield.posture.snapshot-checkpoint.v1"
AUDIT_RECORD_SCHEMA = "ironshield.posture.audit-record.v1"
AUDIT_CHECKPOINT_SCHEMA = "ironshield.posture.audit-checkpoint.v1"
PENDING_COMMIT_SCHEMA = "ironshield.posture.pending-commit.v1"
GENESIS_HASH = "0" * 64
_LOCK_TIMEOUT_SECONDS = 30.0
_LARGE_VALUE_THRESHOLD_BYTES = 2048

_ROOT_LOCKS_GUARD = threading.Lock()
_ROOT_LOCKS: dict[str, threading.RLock] = {}


class PostureStorageError(RuntimeError):
    """Base error for durable posture storage failures."""


class PostureIntegrityError(PostureStorageError):
    """Raised when persisted posture data fails an integrity check."""


@dataclass(frozen=True)
class SnapshotIndexEntry:
    snapshot_id: str
    object_hash: str
    collected_at: str
    sequence: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SNAPSHOT_INDEX_SCHEMA,
            "snapshot_id": self.snapshot_id,
            "object_hash": self.object_hash,
            "collected_at": self.collected_at,
            "sequence": self.sequence,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SnapshotIndexEntry":
        if value.get("schema") != SNAPSHOT_INDEX_SCHEMA:
            raise PostureIntegrityError("Unsupported posture snapshot index schema.")
        snapshot_id = str(value.get("snapshot_id", "")).strip()
        object_hash = str(value.get("object_hash", "")).strip().casefold()
        if not snapshot_id:
            raise PostureIntegrityError("Snapshot index entry is missing snapshot_id.")
        if not _is_sha256(object_hash):
            raise PostureIntegrityError("Snapshot index entry has an invalid object hash.")
        try:
            sequence = int(value.get("sequence", 0))
        except (TypeError, ValueError) as exc:
            raise PostureIntegrityError("Snapshot index entry has an invalid sequence.") from exc
        if sequence < 1:
            raise PostureIntegrityError("Snapshot index sequence must be positive.")
        return cls(
            snapshot_id=snapshot_id,
            object_hash=object_hash,
            collected_at=str(value.get("collected_at", "")),
            sequence=sequence,
        )


@dataclass(frozen=True)
class AuditRecord:
    sequence: int
    previous_hash: str
    record_hash: str
    entry_id: str
    entry: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": AUDIT_RECORD_SCHEMA,
            "sequence": self.sequence,
            "previous_hash": self.previous_hash,
            "record_hash": self.record_hash,
            "entry_id": self.entry_id,
            "entry": self.entry,
        }


@dataclass(frozen=True)
class IntegrityValidation:
    valid: bool
    record_count: int = 0
    tail_hash: str = GENESIS_HASH
    error: str = ""

    def require_valid(self) -> "IntegrityValidation":
        if not self.valid:
            raise PostureIntegrityError(self.error or "Posture storage validation failed.")
        return self


_T = TypeVar("_T")


class PostureStorage:
    """Content-addressed snapshots plus an append-only, hash-chained audit log.

    Snapshot objects are immutable canonical JSON files. A compact JSONL index
    preserves collection order and maps stable snapshot IDs to object hashes.
    Audit entries are wrapped in a hash chain and appended under a re-entrant
    process lock with flush/fsync before returning.
    """

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.objects_dir = self.root / "objects"
        self.values_dir = self.root / "values"
        self.snapshot_index_path = self.root / "snapshots.jsonl"
        self.snapshot_checkpoint_path = self.root / "snapshot-checkpoint.json"
        self.audit_path = self.root / "audit.jsonl"
        self.audit_checkpoint_path = self.root / "audit-checkpoint.json"
        self.lock_path = self.root / ".posture.lock"
        self.pending_commit_path = self.root / ".pending-commit.json"
        self._lock = _shared_root_lock(self.root)
        self._transaction_state = threading.local()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Serialize one logical store operation across threads and processes.

        The outermost transaction holds a kernel-enforced lock file for its
        entire duration. Nested storage calls on the same instance are
        re-entrant and reuse that lock. Any durable commit left pending by a
        crash or I/O failure is completed before new state is observed.
        """

        with self._lock:
            depth = int(getattr(self._transaction_state, "depth", 0))
            if depth:
                self._transaction_state.depth = depth + 1
                try:
                    yield
                finally:
                    self._transaction_state.depth = depth
                return

            self.root.mkdir(parents=True, exist_ok=True)
            try:
                lock_handle = self.lock_path.open("a+b")
            except OSError as exc:
                raise PostureStorageError(f"Could not lock posture store {self.root}: {exc}") from exc
            with lock_handle:
                _initialize_lock_byte(lock_handle)
                _acquire_file_lock(lock_handle, _LOCK_TIMEOUT_SECONDS)
                self._transaction_state.depth = 1
                try:
                    self._recover_pending_unlocked()
                    yield
                finally:
                    self._transaction_state.depth = 0
                    _release_file_lock(lock_handle)

    def store_snapshot(self, snapshot: object) -> SnapshotIndexEntry:
        entry, _records = self.commit_collection(snapshot, ())
        return entry

    def commit_collection(
        self,
        snapshot: object,
        audit_entries: list[object] | tuple[object, ...],
    ) -> tuple[SnapshotIndexEntry, tuple[AuditRecord, ...]]:
        """Durably publish a snapshot and its audit entries as one recoverable commit."""

        snapshot_payload = _as_dict(snapshot)
        audit_payloads = tuple(_as_dict(entry) for entry in audit_entries)
        pending = {
            "schema": PENDING_COMMIT_SCHEMA,
            "snapshot": snapshot_payload,
            "audit_entries": list(audit_payloads),
        }
        with self.transaction():
            self._write_pending_unlocked(pending)
            try:
                index_entry = self._store_snapshot_payload_unlocked(snapshot_payload)
                records = tuple(self._append_audit_payload_unlocked(entry) for entry in audit_payloads)
            except Exception:
                # Leave the complete pending intent in place. The next store
                # transaction will finish it idempotently before reading state.
                raise
            self._clear_pending_unlocked()
            return index_entry, records

    def load_snapshot(self, snapshot_id_or_hash: str, model_type: type[_T] | None = None) -> _T | dict[str, Any]:
        key = str(snapshot_id_or_hash).strip()
        with self.transaction():
            # Snapshot IDs are themselves SHA-256 values in the core model, so
            # resolve the index namespace before interpreting a 64-hex key as a
            # raw content-object hash.
            matches = [entry for entry in self._read_snapshot_index_unlocked(validate_objects=False) if entry.snapshot_id == key]
            if matches:
                object_hash = matches[-1].object_hash
            elif _is_sha256(key):
                object_hash = key.casefold()
            else:
                raise KeyError(f"Unknown posture snapshot: {key}")
            payload = self._read_snapshot_object_unlocked(object_hash)
            if matches:
                self._validate_entry_payload(matches[-1], payload)
        return _hydrate(payload, model_type or _posture_model("PostureSnapshot"))

    def list_snapshot_entries(self, *, newest_first: bool = False) -> list[SnapshotIndexEntry]:
        with self.transaction():
            entries = self._read_snapshot_index_unlocked(validate_objects=False)
        return list(reversed(entries)) if newest_first else entries

    def load_snapshot_entry(
        self,
        entry: SnapshotIndexEntry,
        model_type: type[_T] | None = None,
    ) -> _T | dict[str, Any]:
        """Load an already-validated index entry without reparsing the index."""

        with self.transaction():
            payload = self._read_snapshot_object_unlocked(entry.object_hash)
            self._validate_entry_payload(entry, payload)
            return _hydrate(payload, model_type or _posture_model("PostureSnapshot"))

    def list_snapshots(
        self,
        *,
        newest_first: bool = False,
        limit: int | None = None,
        model_type: type[_T] | None = None,
    ) -> list[_T | dict[str, Any]]:
        with self.transaction():
            entries = self._read_snapshot_index_unlocked(validate_objects=False)
            if newest_first:
                entries.reverse()
            if limit is not None:
                entries = entries[: max(0, int(limit))]
            snapshot_type = model_type or _posture_model("PostureSnapshot")
            snapshots: list[_T | dict[str, Any]] = []
            for entry in entries:
                payload = self._read_snapshot_object_unlocked(entry.object_hash)
                self._validate_entry_payload(entry, payload)
                snapshots.append(_hydrate(payload, snapshot_type))
            return snapshots

    def initial_snapshot(self, model_type: type[_T] | None = None) -> _T | dict[str, Any] | None:
        with self.transaction():
            entries = self._read_snapshot_index_unlocked(validate_objects=False)
            if not entries:
                return None
            payload = self._read_snapshot_object_unlocked(entries[0].object_hash)
            self._validate_entry_payload(entries[0], payload)
            return _hydrate(payload, model_type or _posture_model("PostureSnapshot"))

    def latest_snapshot(self, model_type: type[_T] | None = None) -> _T | dict[str, Any] | None:
        with self.transaction():
            entries = self._read_snapshot_index_unlocked(validate_objects=False)
            if not entries:
                return None
            payload = self._read_snapshot_object_unlocked(entries[-1].object_hash)
            self._validate_entry_payload(entries[-1], payload)
            return _hydrate(payload, model_type or _posture_model("PostureSnapshot"))

    def compare_snapshots(self, older: str, newer: str) -> list[Any]:
        with self.transaction():
            old_snapshot = self.load_snapshot(older)
            new_snapshot = self.load_snapshot(newer)
            from .comparison import compare_snapshots

            return list(compare_snapshots(old_snapshot, new_snapshot))

    def append_audit_entry(self, entry: object) -> AuditRecord:
        entry_payload = _as_dict(entry)
        entry_id = _identifier(entry_payload, "audit_id", "entry_id", "id") or hashlib.sha256(
            _canonical_bytes(entry_payload)
        ).hexdigest()

        with self.transaction():
            return self._append_audit_payload_unlocked(entry_payload, entry_id=entry_id)

    def iter_audit_records(self) -> list[AuditRecord]:
        with self.transaction():
            validation, records = self._read_audit_unlocked()
            if validation.valid:
                validation = self._validate_audit_checkpoint_unlocked(validation)
            if not validation.valid and "truncated tail" not in validation.error.casefold():
                validation.require_valid()
            return records

    def list_audit_entries(self, model_type: type[_T] | None = None) -> list[_T | dict[str, Any]]:
        entry_type = model_type or _posture_model("PostureAuditEntry")
        return [_hydrate(record.entry, entry_type) for record in self.iter_audit_records()]

    def audit_tail(self) -> tuple[int, str]:
        validation = self.validate_audit_chain()
        validation.require_valid()
        return validation.record_count, validation.tail_hash

    def validate_audit_tail(self, expected_hash: str, expected_count: int | None = None) -> IntegrityValidation:
        validation = self.validate_audit_chain()
        if not validation.valid:
            return validation
        if expected_count is not None and validation.record_count != int(expected_count):
            return IntegrityValidation(
                False,
                validation.record_count,
                validation.tail_hash,
                f"Audit record count mismatch: expected {expected_count}, found {validation.record_count}.",
            )
        normalized = str(expected_hash).strip().casefold()
        if validation.tail_hash != normalized:
            return IntegrityValidation(
                False,
                validation.record_count,
                validation.tail_hash,
                "Audit tail hash does not match the trusted value.",
            )
        return validation

    def validate_audit_chain(self) -> IntegrityValidation:
        with self.transaction():
            validation, _records = self._read_audit_unlocked()
            if validation.valid:
                validation = self._validate_audit_checkpoint_unlocked(validation)
            return validation

    def validate_snapshot_index(self) -> IntegrityValidation:
        with self.transaction():
            try:
                entries = self._read_snapshot_index_unlocked(validate_objects=True)
            except PostureIntegrityError as exc:
                return IntegrityValidation(False, error=str(exc))
            tail = entries[-1].object_hash if entries else GENESIS_HASH
            return self._validate_snapshot_checkpoint_unlocked(IntegrityValidation(True, len(entries), tail))

    def validate_snapshot_tail_checkpoint(self) -> IntegrityValidation:
        """Validate index structure and its durable tail without loading every object."""

        with self.transaction():
            try:
                entries = self._read_snapshot_index_unlocked(validate_objects=False)
            except PostureIntegrityError as exc:
                return IntegrityValidation(False, error=str(exc))
            tail = entries[-1].object_hash if entries else GENESIS_HASH
            return self._validate_snapshot_checkpoint_unlocked(IntegrityValidation(True, len(entries), tail))

    def _object_path(self, object_hash: str) -> Path:
        return self.objects_dir / object_hash[:2] / f"{object_hash}.json"

    def _store_snapshot_payload_unlocked(
        self,
        payload: Mapping[str, Any],
        *,
        snapshot_id: str | None = None,
        collected_at: str | None = None,
        allow_checkpoint_repair: bool = False,
    ) -> SnapshotIndexEntry:
        snapshot_payload = dict(payload)
        resolved_id = snapshot_id or _identifier(snapshot_payload, "snapshot_id", "id")
        if not resolved_id:
            raise ValueError("Posture snapshot requires snapshot_id or id.")
        resolved_time = collected_at if collected_at is not None else _text_field(
            snapshot_payload, "collected_at", "timestamp", "created_at"
        )
        persisted_payload = self._externalize_large_values_unlocked(snapshot_payload)
        content = _canonical_bytes({"schema": SNAPSHOT_OBJECT_SCHEMA, "snapshot": persisted_payload})
        content_hash = hashlib.sha256(content).hexdigest()
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self._write_object_once(self._object_path(content_hash), content)
        entries = self._read_snapshot_index_unlocked(validate_objects=False)
        checkpoint = self._validate_snapshot_checkpoint_unlocked(
            IntegrityValidation(True, len(entries), entries[-1].object_hash if entries else GENESIS_HASH)
        )
        if not checkpoint.valid and not allow_checkpoint_repair:
            checkpoint.require_valid()
        for entry in entries:
            if entry.snapshot_id != resolved_id:
                continue
            if entry.object_hash != content_hash:
                raise PostureIntegrityError(
                    f"Snapshot ID {resolved_id!r} is already bound to a different immutable object."
                )
            existing_payload = self._read_snapshot_object_unlocked(entry.object_hash)
            self._validate_entry_payload(entry, existing_payload)
            if allow_checkpoint_repair:
                self._write_snapshot_checkpoint_unlocked(len(entries), entries[-1].object_hash)
            return entry
        entry = SnapshotIndexEntry(resolved_id, content_hash, resolved_time, len(entries) + 1)
        _append_jsonl(self.snapshot_index_path, entry.to_dict())
        self._write_snapshot_checkpoint_unlocked(entry.sequence, entry.object_hash)
        return entry

    def _externalize_large_values_unlocked(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        persisted = json.loads(_canonical_bytes(dict(payload)).decode("utf-8"))
        settings = persisted.get("settings")
        if not isinstance(settings, list):
            return persisted
        for setting in settings:
            if not isinstance(setting, dict):
                continue
            value_hash = str(setting.get("value_hash", "")).casefold()
            if "value" not in setting:
                continue
            value_bytes = _canonical_bytes(setting.get("value"))
            if len(value_bytes) < _LARGE_VALUE_THRESHOLD_BYTES:
                continue
            if not _is_sha256(value_hash) or hashlib.sha256(value_bytes).hexdigest() != value_hash:
                raise PostureIntegrityError("Large posture value hash does not match its canonical JSON.")
            value_path = self.values_dir / value_hash[:2] / f"{value_hash}.json"
            self._write_object_once(value_path, value_bytes)
            setting.pop("value", None)
            setting["value_ref"] = value_hash
            setting["value_size"] = len(value_bytes)
        return persisted

    def _resolve_large_values_unlocked(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        resolved = json.loads(_canonical_bytes(dict(payload)).decode("utf-8"))
        settings = resolved.get("settings")
        if not isinstance(settings, list):
            return resolved
        for setting in settings:
            if not isinstance(setting, dict) or "value_ref" not in setting:
                continue
            value_hash = str(setting.get("value_ref", "")).casefold()
            if not _is_sha256(value_hash) or str(setting.get("value_hash", "")).casefold() != value_hash:
                raise PostureIntegrityError("Posture value reference does not match its declared hash.")
            value_path = self.values_dir / value_hash[:2] / f"{value_hash}.json"
            try:
                value_bytes = value_path.read_bytes()
            except OSError as exc:
                raise PostureIntegrityError(f"Missing posture value object {value_hash}: {exc}") from exc
            if hashlib.sha256(value_bytes).hexdigest() != value_hash:
                raise PostureIntegrityError(f"Posture value object {value_hash} failed its content hash check.")
            try:
                value = json.loads(value_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PostureIntegrityError(f"Posture value object {value_hash} is not valid JSON.") from exc
            setting["value"] = value
            setting.pop("value_ref", None)
            setting.pop("value_size", None)
        return resolved

    def _append_audit_payload_unlocked(
        self,
        entry_payload: Mapping[str, Any],
        *,
        entry_id: str | None = None,
        allow_checkpoint_repair: bool = False,
    ) -> AuditRecord:
        payload = dict(entry_payload)
        resolved_id = entry_id or _identifier(payload, "audit_id", "entry_id", "id") or hashlib.sha256(
            _canonical_bytes(payload)
        ).hexdigest()
        validation, records = self._read_audit_unlocked()
        if not validation.valid and "truncated tail" in validation.error.casefold():
            prefix_validation = IntegrityValidation(
                True,
                validation.record_count,
                validation.tail_hash,
            )
            checkpoint = self._validate_audit_checkpoint_unlocked(prefix_validation)
            if not checkpoint.valid and not allow_checkpoint_repair:
                checkpoint.require_valid()
            self._quarantine_truncated_audit_tail_unlocked()
            validation = prefix_validation
        else:
            validation.require_valid()
            checkpoint = self._validate_audit_checkpoint_unlocked(validation)
        if not checkpoint.valid and not allow_checkpoint_repair:
            checkpoint.require_valid()
        for existing in records:
            if existing.entry_id != resolved_id:
                continue
            if existing.entry != payload:
                raise PostureIntegrityError(
                    f"Audit entry ID {resolved_id!r} is already bound to different content."
                )
            if allow_checkpoint_repair:
                self._write_audit_checkpoint_unlocked(validation.record_count, validation.tail_hash)
            return existing
        sequence = len(records) + 1
        previous_hash = validation.tail_hash
        unsigned = {
            "schema": AUDIT_RECORD_SCHEMA,
            "sequence": sequence,
            "previous_hash": previous_hash,
            "entry_id": resolved_id,
            "entry": payload,
        }
        record_hash = hashlib.sha256(_canonical_bytes(unsigned)).hexdigest()
        record = AuditRecord(sequence, previous_hash, record_hash, resolved_id, payload)
        _append_jsonl(self.audit_path, record.to_dict())
        self._write_audit_checkpoint_unlocked(sequence, record_hash)
        return record

    def _quarantine_truncated_audit_tail_unlocked(self) -> None:
        """Preserve a crash-truncated suffix, then restore the exact valid prefix.

        The caller must first validate the complete prefix and its durable
        checkpoint while holding the store transaction lock. Historical bytes
        are never rewritten; only bytes after the final newline are detached.
        """

        try:
            content = self.audit_path.read_bytes()
        except OSError as exc:
            raise PostureStorageError(f"Could not read truncated posture audit tail: {exc}") from exc
        if not content or content.endswith(b"\n"):
            raise PostureIntegrityError("Posture audit tail changed before recovery could complete.")
        boundary = content.rfind(b"\n")
        prefix_length = boundary + 1 if boundary >= 0 else 0
        fragment = content[prefix_length:]
        fragment_hash = hashlib.sha256(fragment).hexdigest()
        fragment_path = self.root / "audit-tail-fragments" / f"{fragment_hash}.part"
        self._write_object_once(fragment_path, fragment)
        try:
            with self.audit_path.open("r+b") as handle:
                handle.seek(prefix_length)
                handle.truncate()
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise PostureStorageError(f"Could not detach truncated posture audit tail: {exc}") from exc

    def _write_audit_checkpoint_unlocked(self, record_count: int, tail_hash: str) -> None:
        payload = {
            "schema": AUDIT_CHECKPOINT_SCHEMA,
            "record_count": int(record_count),
            "tail_hash": str(tail_hash).casefold(),
        }
        temporary = self.audit_checkpoint_path.with_suffix(".tmp")
        try:
            with temporary.open("wb") as handle:
                handle.write(_canonical_bytes(payload))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.audit_checkpoint_path)
        except OSError as exc:
            raise PostureStorageError(f"Could not write posture audit checkpoint: {exc}") from exc

    def _write_snapshot_checkpoint_unlocked(self, record_count: int, tail_hash: str) -> None:
        payload = {
            "schema": SNAPSHOT_CHECKPOINT_SCHEMA,
            "record_count": int(record_count),
            "tail_hash": str(tail_hash).casefold(),
        }
        temporary = self.snapshot_checkpoint_path.with_suffix(".tmp")
        try:
            with temporary.open("wb") as handle:
                handle.write(_canonical_bytes(payload))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.snapshot_checkpoint_path)
        except OSError as exc:
            raise PostureStorageError(f"Could not write posture snapshot checkpoint: {exc}") from exc

    def _validate_snapshot_checkpoint_unlocked(self, validation: IntegrityValidation) -> IntegrityValidation:
        return self._validate_checkpoint_file_unlocked(
            self.snapshot_checkpoint_path,
            SNAPSHOT_CHECKPOINT_SCHEMA,
            validation,
            "Snapshot index",
        )

    def _validate_audit_checkpoint_unlocked(self, validation: IntegrityValidation) -> IntegrityValidation:
        return self._validate_checkpoint_file_unlocked(
            self.audit_checkpoint_path,
            AUDIT_CHECKPOINT_SCHEMA,
            validation,
            "Audit ledger",
        )

    @staticmethod
    def _validate_checkpoint_file_unlocked(
        path: Path,
        schema: str,
        validation: IntegrityValidation,
        label: str,
    ) -> IntegrityValidation:
        try:
            content = path.read_bytes()
        except FileNotFoundError:
            if validation.record_count == 0:
                return validation
            return IntegrityValidation(
                False,
                validation.record_count,
                validation.tail_hash,
                f"{label} checkpoint is missing for non-empty history.",
            )
        except OSError as exc:
            return IntegrityValidation(False, validation.record_count, validation.tail_hash, str(exc))
        try:
            value = json.loads(content.decode("utf-8"))
            if not isinstance(value, dict):
                raise TypeError("checkpoint must be an object")
            count = int(value.get("record_count", -1))
            tail_hash = str(value.get("tail_hash", "")).casefold()
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            return IntegrityValidation(False, validation.record_count, validation.tail_hash, f"Invalid audit checkpoint: {exc}")
        if value.get("schema") != schema:
            return IntegrityValidation(False, validation.record_count, validation.tail_hash, f"Unsupported {label.casefold()} checkpoint schema.")
        if count != validation.record_count or tail_hash != validation.tail_hash:
            return IntegrityValidation(
                False,
                validation.record_count,
                validation.tail_hash,
                f"{label} does not match its durable tail checkpoint; records may have been truncated.",
            )
        return validation

    def _write_pending_unlocked(self, value: Mapping[str, Any]) -> None:
        content = _canonical_bytes(dict(value))
        temporary = self.pending_commit_path.with_suffix(".tmp")
        try:
            with temporary.open("wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.pending_commit_path)
        except OSError as exc:
            raise PostureStorageError(f"Could not write posture commit journal: {exc}") from exc

    def _clear_pending_unlocked(self) -> None:
        try:
            self.pending_commit_path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PostureStorageError(f"Could not clear posture commit journal: {exc}") from exc

    def _recover_pending_unlocked(self) -> None:
        try:
            content = self.pending_commit_path.read_bytes()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PostureStorageError(f"Could not read posture commit journal: {exc}") from exc
        try:
            pending = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PostureIntegrityError("Posture commit journal is not valid JSON.") from exc
        if not isinstance(pending, dict) or pending.get("schema") != PENDING_COMMIT_SCHEMA:
            raise PostureIntegrityError("Posture commit journal has an unsupported schema.")
        snapshot = pending.get("snapshot")
        entries = pending.get("audit_entries", [])
        if not isinstance(snapshot, dict) or not isinstance(entries, list) or not all(
            isinstance(entry, dict) for entry in entries
        ):
            raise PostureIntegrityError("Posture commit journal has invalid content.")
        self._store_snapshot_payload_unlocked(snapshot, allow_checkpoint_repair=True)
        for entry in entries:
            self._append_audit_payload_unlocked(entry, allow_checkpoint_repair=True)
        self._clear_pending_unlocked()

    def _write_object_once(self, path: Path, content: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary: Path | None = path.with_name(
            f".{path.name}.{os.getpid()}.{threading.get_ident()}.{time.time_ns()}.tmp"
        )
        try:
            assert temporary is not None
            with temporary.open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            if path.exists():
                existing = path.read_bytes()
                if existing == content:
                    return
                # Preserve a corrupt/short legacy object before repairing the
                # content-addressed final path from the fully fsynced temp file.
                corrupt_hash = hashlib.sha256(existing).hexdigest()[:12]
                corrupt_path = path.with_name(f"{path.name}.corrupt-{corrupt_hash}-{time.time_ns()}")
                path.rename(corrupt_path)
            try:
                os.link(temporary, path)
            except FileExistsError:
                if path.read_bytes() != content:
                    raise PostureIntegrityError(
                        f"Content-addressed posture object {path.name} has unexpected content."
                    )
            except OSError:
                # Same-directory rename is atomic on supported Windows bundle
                # filesystems and is used only while the final path is absent.
                if path.exists():
                    if path.read_bytes() != content:
                        raise PostureIntegrityError(
                            f"Content-addressed posture object {path.name} has unexpected content."
                        )
                else:
                    temporary.rename(path)
                    temporary = None
        except OSError as exc:
            raise PostureStorageError(f"Could not publish posture object {path.name}: {exc}") from exc
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass

    def _read_snapshot_index_unlocked(self, *, validate_objects: bool = False) -> list[SnapshotIndexEntry]:
        values = _read_jsonl(self.snapshot_index_path)
        entries: list[SnapshotIndexEntry] = []
        identifiers: dict[str, str] = {}
        for offset, value in enumerate(values, start=1):
            try:
                entry = SnapshotIndexEntry.from_dict(value)
            except PostureIntegrityError as exc:
                raise PostureIntegrityError(f"Invalid snapshot index line {offset}: {exc}") from exc
            if entry.sequence != offset:
                raise PostureIntegrityError(
                    f"Snapshot index sequence mismatch at line {offset}: found {entry.sequence}."
                )
            known_hash = identifiers.get(entry.snapshot_id)
            if known_hash is not None and known_hash != entry.object_hash:
                raise PostureIntegrityError(f"Snapshot ID {entry.snapshot_id!r} maps to multiple objects.")
            if known_hash is not None:
                raise PostureIntegrityError(f"Duplicate snapshot index entry for {entry.snapshot_id!r}.")
            identifiers[entry.snapshot_id] = entry.object_hash
            if validate_objects:
                payload = self._read_snapshot_object_unlocked(entry.object_hash)
                self._validate_entry_payload(entry, payload)
            entries.append(entry)
        return entries

    @staticmethod
    def _validate_entry_payload(entry: SnapshotIndexEntry, payload: Mapping[str, Any]) -> None:
        payload_id = _identifier(payload, "snapshot_id", "id")
        payload_time = _text_field(payload, "collected_at", "timestamp", "created_at")
        if payload_id != entry.snapshot_id:
            raise PostureIntegrityError(
                f"Snapshot index entry {entry.snapshot_id!r} points to object {payload_id!r}."
            )
        if payload_time != entry.collected_at:
            raise PostureIntegrityError(
                f"Snapshot index timestamp for {entry.snapshot_id!r} does not match its object."
            )

    def _read_snapshot_object_unlocked(self, object_hash: str) -> dict[str, Any]:
        if not _is_sha256(object_hash):
            raise PostureIntegrityError("Invalid posture object hash.")
        path = self._object_path(object_hash)
        try:
            content = path.read_bytes()
        except OSError as exc:
            raise PostureIntegrityError(f"Missing posture object {object_hash}: {exc}") from exc
        actual_hash = hashlib.sha256(content).hexdigest()
        if actual_hash != object_hash:
            raise PostureIntegrityError(f"Posture object {object_hash} failed its content hash check.")
        try:
            envelope = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PostureIntegrityError(f"Posture object {object_hash} is not valid JSON.") from exc
        if not isinstance(envelope, dict) or envelope.get("schema") != SNAPSHOT_OBJECT_SCHEMA:
            raise PostureIntegrityError(f"Posture object {object_hash} has an unsupported schema.")
        payload = envelope.get("snapshot")
        if not isinstance(payload, dict):
            raise PostureIntegrityError(f"Posture object {object_hash} has no snapshot payload.")
        return self._resolve_large_values_unlocked(payload)

    def _read_audit_unlocked(self) -> tuple[IntegrityValidation, list[AuditRecord]]:
        try:
            values, truncated_tail = _read_jsonl_prefix(self.audit_path)
        except PostureIntegrityError as exc:
            return IntegrityValidation(False, error=str(exc)), []
        records: list[AuditRecord] = []
        previous_hash = GENESIS_HASH
        entry_ids: set[str] = set()
        for offset, value in enumerate(values, start=1):
            try:
                if value.get("schema") != AUDIT_RECORD_SCHEMA:
                    raise PostureIntegrityError("Unsupported audit schema.")
                sequence = int(value.get("sequence", 0))
                record_previous = str(value.get("previous_hash", "")).casefold()
                record_hash = str(value.get("record_hash", "")).casefold()
                entry_id = str(value.get("entry_id", "")).strip()
                entry = value.get("entry")
                if sequence != offset:
                    raise PostureIntegrityError(f"Expected sequence {offset}, found {sequence}.")
                if record_previous != previous_hash:
                    raise PostureIntegrityError("Previous hash does not match the validated audit tail.")
                if not _is_sha256(record_hash):
                    raise PostureIntegrityError("Audit record hash is invalid.")
                if not entry_id:
                    raise PostureIntegrityError("Audit record is missing entry_id.")
                if entry_id in entry_ids:
                    raise PostureIntegrityError(f"Duplicate audit entry ID {entry_id!r}.")
                if not isinstance(entry, dict):
                    raise PostureIntegrityError("Audit record entry must be an object.")
                unsigned = {
                    "schema": AUDIT_RECORD_SCHEMA,
                    "sequence": sequence,
                    "previous_hash": record_previous,
                    "entry_id": entry_id,
                    "entry": entry,
                }
                calculated = hashlib.sha256(_canonical_bytes(unsigned)).hexdigest()
                if calculated != record_hash:
                    raise PostureIntegrityError("Audit record content hash does not match.")
            except (TypeError, ValueError, PostureIntegrityError) as exc:
                return (
                    IntegrityValidation(False, len(records), previous_hash, f"Invalid audit line {offset}: {exc}"),
                    records,
                )
            record = AuditRecord(sequence, record_previous, record_hash, entry_id, dict(entry))
            records.append(record)
            entry_ids.add(entry_id)
            previous_hash = record_hash
        if truncated_tail:
            return (
                IntegrityValidation(
                    False,
                    len(records),
                    previous_hash,
                    f"Posture JSONL file {self.audit_path.name} has a truncated tail; validated prefix retained read-only.",
                ),
                records,
            )
        return IntegrityValidation(True, len(records), previous_hash), records


# Compatibility alias: callers may prefer the shorter domain name.
PostureStore = PostureStorage


def _shared_root_lock(root: Path) -> threading.RLock:
    try:
        key = str(root.resolve()).casefold()
    except OSError:
        key = str(root.absolute()).casefold()
    with _ROOT_LOCKS_GUARD:
        lock = _ROOT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _ROOT_LOCKS[key] = lock
        return lock


def _initialize_lock_byte(handle: Any) -> None:
    handle.seek(0, os.SEEK_END)
    if handle.tell() == 0:
        handle.write(b"\0")
        handle.flush()
        os.fsync(handle.fileno())
    handle.seek(0)


def _acquire_file_lock(handle: Any, timeout_seconds: float) -> None:
    deadline = time.monotonic() + max(0.1, float(timeout_seconds))
    if os.name == "nt":
        import msvcrt

        while True:
            try:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise PostureStorageError("Timed out waiting for the posture store lock.") from exc
                time.sleep(0.05)
    else:  # pragma: no cover - IronShield ships for Windows; kept for developer tooling.
        import fcntl

        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise PostureStorageError("Timed out waiting for the posture store lock.") from exc
                time.sleep(0.05)


def _release_file_lock(handle: Any) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - IronShield ships for Windows.
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError as exc:
        raise PostureStorageError("Could not release the posture store lock.") from exc


def _append_jsonl(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = _canonical_bytes(dict(value)) + b"\n"
    try:
        with path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise PostureStorageError(f"Could not append posture record to {path}: {exc}") from exc


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise PostureStorageError(f"Could not read posture JSONL file {path}: {exc}") from exc
    if not content:
        return []
    if not content.endswith(b"\n"):
        raise PostureIntegrityError(f"Posture JSONL file {path.name} has a truncated tail.")
    values: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        if not raw_line.strip():
            raise PostureIntegrityError(f"Posture JSONL file {path.name} has a blank line at {line_number}.")
        try:
            value = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PostureIntegrityError(
                f"Posture JSONL file {path.name} has invalid JSON at line {line_number}."
            ) from exc
        if not isinstance(value, dict):
            raise PostureIntegrityError(
                f"Posture JSONL file {path.name} must contain objects (line {line_number})."
            )
        values.append(value)
    return values


def _read_jsonl_prefix(path: Path) -> tuple[list[dict[str, Any]], bool]:
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return [], False
    except OSError as exc:
        raise PostureStorageError(f"Could not read posture JSONL file {path}: {exc}") from exc
    if not content:
        return [], False
    truncated = not content.endswith(b"\n")
    complete_content = content
    if truncated:
        boundary = content.rfind(b"\n")
        complete_content = content[: boundary + 1] if boundary >= 0 else b""
    values: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(complete_content.splitlines(), start=1):
        if not raw_line.strip():
            raise PostureIntegrityError(f"Posture JSONL file {path.name} has a blank line at {line_number}.")
        try:
            value = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PostureIntegrityError(
                f"Posture JSONL file {path.name} has invalid JSON at line {line_number}."
            ) from exc
        if not isinstance(value, dict):
            raise PostureIntegrityError(
                f"Posture JSONL file {path.name} must contain objects (line {line_number})."
            )
        values.append(value)
    return values, truncated


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _as_dict(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        payload = dict(value)
    else:
        to_dict = getattr(value, "to_dict", None)
        if callable(to_dict):
            payload = to_dict()
        elif is_dataclass(value):
            payload = asdict(value)
        else:
            raise TypeError(f"Expected a mapping, dataclass, or to_dict() object, got {type(value).__name__}.")
    if not isinstance(payload, dict):
        raise TypeError("to_dict() must return a dictionary.")
    # Recursively normalize nested dataclasses/enums/to_dict() values before a
    # canonical JSON round trip validates the persisted representation.
    try:
        normalized = canonical_value(payload)
        normalized = json.loads(_canonical_bytes(normalized).decode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise TypeError(f"Posture value is not JSON serializable: {exc}") from exc
    return dict(normalized)


def _hydrate(payload: dict[str, Any], model_type: type[_T] | None) -> _T | dict[str, Any]:
    if model_type is None:
        return dict(payload)
    from_dict = getattr(model_type, "from_dict", None)
    if callable(from_dict):
        return from_dict(dict(payload))
    try:
        return model_type(**payload)
    except TypeError as exc:
        raise PostureStorageError(f"Could not hydrate {model_type.__name__}: {exc}") from exc


def _posture_model(name: str) -> type[Any] | None:
    try:
        from . import models
    except ImportError:
        return None
    value = getattr(models, name, None)
    return value if isinstance(value, type) else None


def _identifier(value: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        candidate = str(value.get(key, "") or "").strip()
        if candidate:
            return candidate
    return ""


def _text_field(value: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        candidate = value.get(key)
        if candidate is not None and str(candidate).strip():
            return str(candidate)
    return ""


def _is_sha256(value: str) -> bool:
    text = str(value).strip().casefold()
    return len(text) == 64 and all(character in "0123456789abcdef" for character in text)
