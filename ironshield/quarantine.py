from __future__ import annotations

import json
import shutil
import uuid
import os
import re
import hashlib
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import DetectionReason, ScanFinding, utc_now_iso
from .paths import quarantine_dir
from .safe_io import safe_write_text
from .utils import sha256_file
from .locking import file_lock
from .file_safety import regular_path, locked_file, delete_open_file, copy_alternate_streams


@dataclass
class QuarantineRecord:
    id: str
    original_path: str
    quarantined_path: str
    sha256: str
    size: int
    reasons: list[DetectionReason]
    date_quarantined: str
    restored_at: str | None = None
    deleted_at: str | None = None
    state: str = "active"
    restore_path: str | None = None

    @property
    def active(self) -> bool:
        return not self.restored_at and not self.deleted_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "original_path": self.original_path,
            "quarantined_path": self.quarantined_path,
            "sha256": self.sha256,
            "size": self.size,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "date_quarantined": self.date_quarantined,
            "restored_at": self.restored_at,
            "deleted_at": self.deleted_at,
            "state": self.state,
            "restore_path": self.restore_path,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "QuarantineRecord":
        return cls(
            id=str(data["id"]),
            original_path=str(data["original_path"]),
            quarantined_path=str(data["quarantined_path"]),
            sha256=str(data["sha256"]),
            size=int(data.get("size", 0)),
            reasons=[DetectionReason.from_dict(item) for item in data.get("reasons", [])],
            date_quarantined=str(data.get("date_quarantined", "")),
            restored_at=data.get("restored_at"),
            deleted_at=data.get("deleted_at"),
            state=str(data.get("state", "active")),
            restore_path=data.get("restore_path"),
        )


@dataclass(frozen=True)
class RestorePreflight:
    record_id: str
    source_path: str
    destination_path: str
    expected_sha256: str
    current_sha256: str | None
    active: bool
    source_exists: bool
    hash_matches: bool
    destination_exists: bool
    parent_exists: bool
    overwrite: bool
    issues: list[str]

    @property
    def can_restore(self) -> bool:
        return self.active and self.source_exists and self.hash_matches and (self.overwrite or not self.destination_exists)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "source_path": self.source_path,
            "destination_path": self.destination_path,
            "expected_sha256": self.expected_sha256,
            "current_sha256": self.current_sha256,
            "active": self.active,
            "source_exists": self.source_exists,
            "hash_matches": self.hash_matches,
            "destination_exists": self.destination_exists,
            "parent_exists": self.parent_exists,
            "overwrite": self.overwrite,
            "can_restore": self.can_restore,
            "issues": self.issues,
        }


class QuarantineVault:
    def __init__(self, root: Path | None = None, remediation_enabled: bool = True) -> None:
        self.root = root or quarantine_dir()
        self.remediation_enabled = remediation_enabled
        self.files_dir = self.root / "files"
        self.meta_dir = self.root / "metadata"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)

    def list_records(self) -> list[QuarantineRecord]:
        records: list[QuarantineRecord] = []
        for path in sorted(self.meta_dir.glob("*.json")):
            try:
                records.append(self.get_record(path.stem))
            except (OSError, json.JSONDecodeError, KeyError, ValueError):
                continue
        return records

    def quarantine(self, finding: ScanFinding) -> QuarantineRecord:
        self._require_remediation()
        source = regular_path(finding.path)
        if finding.source != "file" or "!/" in finding.path:
            raise ValueError("Only real filesystem files can be quarantined.")
        if not finding.sha256 or finding.error:
            raise ValueError("Scan the current file successfully before quarantining it.")
        with file_lock(self.root / "vault.lock"):
            with locked_file(source, delete_access=True) as handle:
                digest = self._hash(handle)
                if digest != finding.sha256:
                    raise ValueError("The file changed since inspection. Rescan it before quarantining.")
                record_id = uuid.uuid4().hex
                destination = self.files_dir.absolute() / f"{record_id}.quarantine"
                regular_path(destination, missing_ok=True)
                record = QuarantineRecord(record_id, str(source), str(destination), digest,
                    os.fstat(handle.fileno()).st_size, finding.reasons, utc_now_iso(), state="preparing")
                # Durable intent precedes any copy/removal; interrupted operations remain discoverable.
                self._write_record(record)
                with destination.open("xb") as output:
                    handle.seek(0)
                    shutil.copyfileobj(handle, output, 1024 * 1024)
                    output.flush()
                    os.fsync(output.fileno())
                copy_alternate_streams(source, destination)
                if sha256_file(destination) != digest:
                    raise OSError("Quarantine copy verification failed; original retained.")
                record.state = "prepared"
                self._write_record(record)
                delete_open_file(handle, source)
            record.state = "active"
            self._write_record(record)
            return record

    def restore(self, record_id: str, restore_to: Path | None = None, overwrite: bool = False) -> QuarantineRecord:
        self._require_remediation()
        with file_lock(self.root / "vault.lock"):
            record = self.get_record(record_id)
            source = self._record_path(record)
            destination = regular_path(restore_to or record.original_path, missing_ok=True)
            if destination.resolve().is_relative_to(self.root.resolve()):
                raise ValueError("Restore outside the quarantine vault.")
            if not record.active:
                raise ValueError("Quarantine record is not active.")
            if destination.exists() and not overwrite:
                raise FileExistsError(str(destination))
            destination.parent.mkdir(parents=True, exist_ok=True)
            with locked_file(source, delete_access=True) as handle:
                if self._hash(handle) != record.sha256:
                    raise ValueError("Quarantined file hash does not match metadata.")
                record.state, record.restore_path = "restoring", str(destination)
                self._write_record(record)
                fd, name = tempfile.mkstemp(prefix=".ironshield-restore-", dir=destination.parent)
                temporary = Path(name)
                try:
                    with os.fdopen(fd, "wb") as output:
                        handle.seek(0)
                        shutil.copyfileobj(handle, output, 1024 * 1024)
                        output.flush()
                        os.fsync(output.fileno())
                    copy_alternate_streams(source, temporary)
                    if sha256_file(temporary) != record.sha256:
                        raise OSError("Restore copy verification failed; vault copy retained.")
                    regular_path(destination, missing_ok=True)
                    if overwrite:
                        os.replace(temporary, destination)
                    else:
                        os.link(temporary, destination)  # Atomic no-overwrite publication.
                        temporary.unlink()
                    delete_open_file(handle, source)
                finally:
                    temporary.unlink(missing_ok=True)
            record.restored_at, record.state = utc_now_iso(), "restored"
            self._write_record(record)
            return record

    def delete_permanently(self, record_id: str) -> QuarantineRecord:
        self._require_remediation()
        with file_lock(self.root / "vault.lock"):
            record = self.get_record(record_id)
            if not record.active:
                raise ValueError("Quarantine record is not active.")
            path = self._record_path(record)
            with locked_file(path, delete_access=True) as handle:
                if self._hash(handle) != record.sha256:
                    raise ValueError("Quarantined file hash does not match metadata.")
                record.state = "deleting"
                self._write_record(record)
                delete_open_file(handle, path)
            record.deleted_at, record.state = utc_now_iso(), "deleted"
            self._write_record(record)
            return record

    def restore_preflight(self, record_id: str, restore_to: Path | None = None, overwrite: bool = False) -> RestorePreflight:
        record = self.get_record(record_id)
        source = self._record_path(record)
        destination = regular_path(restore_to or record.original_path, missing_ok=True)
        if destination.resolve().is_relative_to(self.root.resolve()):
            raise ValueError("Restore outside the quarantine vault.")
        source_exists = source.exists()
        current_hash = sha256_file(source) if source_exists else None
        hash_matches = current_hash == record.sha256
        issues: list[str] = []
        if not record.active:
            issues.append("Quarantine record is not active.")
        if not source_exists:
            issues.append("Quarantined file is missing from the vault.")
        elif not hash_matches:
            issues.append("Quarantined file hash does not match metadata.")
        if destination.exists() and not overwrite:
            issues.append("Destination already exists.")
        if not destination.parent.exists():
            issues.append("Destination parent directory will be created.")
        return RestorePreflight(
            record_id=record.id,
            source_path=str(source),
            destination_path=str(destination),
            expected_sha256=record.sha256,
            current_sha256=current_hash,
            active=record.active,
            source_exists=source_exists,
            hash_matches=hash_matches,
            destination_exists=destination.exists(),
            parent_exists=destination.parent.exists(),
            overwrite=overwrite,
            issues=issues,
        )

    def get_record(self, record_id: str) -> QuarantineRecord:
        if not re.fullmatch(r"[0-9a-f]{32}", record_id):
            raise ValueError("Invalid quarantine record ID.")
        path = self.meta_dir / f"{record_id}.json"
        regular_path(path)
        if not path.exists():
            raise KeyError(record_id)
        record = QuarantineRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
        if record.id != record_id:
            raise ValueError("Quarantine record identity mismatch.")
        source = self._record_path(record)
        # Reconcile interrupted terminal operations without moving/deleting anything.
        if not source.exists() and record.state == "deleting":
            record.deleted_at = record.deleted_at or utc_now_iso()
        if not source.exists() and record.state == "restoring" and record.restore_path:
            target = regular_path(record.restore_path, missing_ok=True)
            if target.exists() and sha256_file(target) == record.sha256:
                record.restored_at = record.restored_at or utc_now_iso()
        return record

    def _record_path(self, record):
        path = Path(record.quarantined_path).absolute()
        if (path.parent != self.files_dir.absolute() or
                not re.fullmatch(re.escape(record.id) + r"(?:\.[A-Za-z0-9_-]+)?\.quarantine", path.name)):
            raise ValueError("Quarantine metadata points outside its assigned vault file.")
        return regular_path(path, missing_ok=True)

    @staticmethod
    def _hash(handle):
        handle.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()

    def _write_record(self, record: QuarantineRecord) -> None:
        self._record_path(record)
        path = self.meta_dir / f"{record.id}.json"
        regular_path(path, missing_ok=True)
        safe_write_text(path, json.dumps(record.to_dict(), indent=2))

    def _require_remediation(self) -> None:
        if not self.remediation_enabled:
            raise PermissionError("Remediation is disabled by managed IronShield policy.")
