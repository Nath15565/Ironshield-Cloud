from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import struct
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Iterable, Mapping, Protocol

from ctypes import wintypes

from .models import utc_now_iso


USN_FIXTURE_SCHEMA = "ironshield.usn-fixture.v1"
USN_PROVIDER = "Windows USN Change Journal"
FILE_ATTRIBUTE_DIRECTORY = 0x00000010

FSCTL_READ_USN_JOURNAL = 0x000900BB
FSCTL_QUERY_USN_JOURNAL = 0x000900F4

ERROR_ACCESS_DENIED = 5
ERROR_INVALID_FUNCTION = 1
ERROR_NOT_SUPPORTED = 50
ERROR_JOURNAL_DELETE_IN_PROGRESS = 1178
ERROR_JOURNAL_NOT_ACTIVE = 1179
ERROR_JOURNAL_ENTRY_DELETED = 1181

USN_REASON_FLAGS = {
    0x00000001: "data_overwrite",
    0x00000002: "data_extend",
    0x00000004: "data_truncation",
    0x00000010: "named_data_overwrite",
    0x00000020: "named_data_extend",
    0x00000040: "named_data_truncation",
    0x00000100: "file_create",
    0x00000200: "file_delete",
    0x00000400: "extended_attributes_change",
    0x00000800: "security_change",
    0x00001000: "rename_old_name",
    0x00002000: "rename_new_name",
    0x00004000: "indexable_change",
    0x00008000: "basic_info_change",
    0x00010000: "hard_link_change",
    0x00020000: "compression_change",
    0x00040000: "encryption_change",
    0x00080000: "object_id_change",
    0x00100000: "reparse_point_change",
    0x00200000: "stream_change",
    0x00400000: "transacted_change",
    0x00800000: "integrity_change",
    0x01000000: "storage_class_change",
    0x80000000: "close",
}

DEFAULT_REASON_MASK = sum(
    flag
    for flag in USN_REASON_FLAGS
    if flag != 0x80000000
)


@dataclass(frozen=True)
class UsnJournalCheckpoint:
    id: str
    volume: str
    journal_id: int
    next_usn: int
    first_usn: int = 0
    lowest_valid_usn: int = 0
    max_usn: int = 0
    maximum_size: int = 0
    allocation_delta: int = 0
    created_at: str = field(default_factory=utc_now_iso)
    source: str = USN_PROVIDER
    status: str = "Ready"
    parse_warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        volume: str,
        journal_id: int,
        next_usn: int,
        *,
        first_usn: int = 0,
        lowest_valid_usn: int = 0,
        max_usn: int = 0,
        maximum_size: int = 0,
        allocation_delta: int = 0,
        created_at: str | None = None,
        status: str = "Ready",
        parse_warnings: Iterable[str] = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> "UsnJournalCheckpoint":
        normalized_volume = normalize_volume(volume)
        checkpoint_id = _stable_id("usn-checkpoint", normalized_volume, journal_id, next_usn)
        return cls(
            id=checkpoint_id,
            volume=normalized_volume,
            journal_id=int(journal_id),
            next_usn=int(next_usn),
            first_usn=int(first_usn),
            lowest_valid_usn=int(lowest_valid_usn),
            max_usn=int(max_usn),
            maximum_size=int(maximum_size),
            allocation_delta=int(allocation_delta),
            created_at=created_at or utc_now_iso(),
            status=status,
            parse_warnings=_dedupe(parse_warnings),
            metadata=dict(metadata or {}),
        )

    def with_cursor(self, next_usn: int, *, status: str = "Ready") -> "UsnJournalCheckpoint":
        return self.create(
            self.volume,
            self.journal_id,
            next_usn,
            first_usn=self.first_usn,
            lowest_valid_usn=self.lowest_valid_usn,
            max_usn=self.max_usn,
            maximum_size=self.maximum_size,
            allocation_delta=self.allocation_delta,
            status=status,
            parse_warnings=self.parse_warnings,
            metadata=self.metadata,
        )

    @property
    def minimum_readable_usn(self) -> int:
        return max(self.first_usn, self.lowest_valid_usn)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "volume": self.volume,
            "journal_id": self.journal_id,
            "next_usn": self.next_usn,
            "first_usn": self.first_usn,
            "lowest_valid_usn": self.lowest_valid_usn,
            "max_usn": self.max_usn,
            "maximum_size": self.maximum_size,
            "allocation_delta": self.allocation_delta,
            "created_at": self.created_at,
            "source": self.source,
            "status": self.status,
            "parse_warnings": list(self.parse_warnings),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "UsnJournalCheckpoint":
        warnings = _string_list(data.get("parse_warnings"))
        volume = _optional_text(data.get("volume"))
        try:
            normalized_volume = normalize_volume(volume)
        except ValueError:
            normalized_volume = volume or "?:"
            warnings.append("Missing or invalid checkpoint volume.")
        journal_id = _int_value(data.get("journal_id"), 0)
        next_usn = _int_value(data.get("next_usn"), 0)
        if journal_id <= 0:
            warnings.append("Missing or invalid journal ID.")
        if next_usn < 0:
            warnings.append("Invalid negative checkpoint USN.")
            next_usn = 0
        checkpoint_id = _optional_text(data.get("id")) or _stable_id(
            "usn-checkpoint", normalized_volume, journal_id, next_usn
        )
        return cls(
            id=checkpoint_id,
            volume=normalized_volume,
            journal_id=journal_id,
            next_usn=next_usn,
            first_usn=_int_value(data.get("first_usn"), 0),
            lowest_valid_usn=_int_value(data.get("lowest_valid_usn"), 0),
            max_usn=_int_value(data.get("max_usn"), 0),
            maximum_size=_int_value(data.get("maximum_size"), 0),
            allocation_delta=_int_value(data.get("allocation_delta"), 0),
            created_at=_optional_text(data.get("created_at")) or utc_now_iso(),
            source=_optional_text(data.get("source")) or USN_PROVIDER,
            status=_optional_text(data.get("status")) or "Ready",
            parse_warnings=_dedupe(warnings),
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata"), Mapping) else {},
        )


@dataclass(frozen=True)
class UsnChangeRecord:
    id: str
    volume: str
    journal_id: int
    usn: int
    timestamp: str
    reason_mask: int
    reason_flags: list[str]
    change_type: str
    file_reference_number: str
    parent_file_reference_number: str
    file_name: str
    path: str | None = None
    is_directory: bool = False
    source_info: int = 0
    security_id: int = 0
    file_attributes: int = 0
    major_version: int = 2
    minor_version: int = 0
    summary: str = ""
    confidence: str = "medium"
    severity: str = "Clean"
    risk_score: int = 0
    parse_warnings: list[str] = field(default_factory=list)
    raw_reference: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "UsnChangeRecord":
        warnings = _string_list(data.get("parse_warnings"))
        volume_text = _optional_text(data.get("volume"))
        try:
            volume = normalize_volume(volume_text)
        except ValueError:
            volume = volume_text or "?:"
            warnings.append("Missing or invalid change-record volume.")
        journal_id = _int_value(data.get("journal_id"), 0)
        usn = _int_value(data.get("usn"), 0)
        timestamp = _optional_text(data.get("timestamp"))
        reason_mask = _int_value(data.get("reason_mask"), 0)
        reason_flags = _string_list(data.get("reason_flags")) or reason_flags_from_mask(reason_mask)
        file_reference = _reference_text(data.get("file_reference_number"))
        parent_reference = _reference_text(data.get("parent_file_reference_number"))
        path = _optional_text(data.get("path")) or None
        file_name = _optional_text(data.get("file_name"))
        if not file_name and path:
            file_name = PureWindowsPath(path).name
        if not timestamp:
            warnings.append("Missing USN record timestamp.")
        if not file_name:
            warnings.append("Missing USN record file name.")
        if not path:
            warnings.append("Full path unavailable; only the file name and reference numbers were recorded.")
        if reason_mask == 0 and not reason_flags:
            warnings.append("Missing USN reason flags.")
        change_type = _optional_text(data.get("change_type")) or change_type_from_reasons(reason_flags)
        target = path or file_name or file_reference or "unknown file"
        summary = _optional_text(data.get("summary")) or change_summary(change_type, target)
        confidence = "high" if path and timestamp else "medium" if file_name else "low"
        record_id = _optional_text(data.get("id")) or _stable_id(
            "usn-change", volume, journal_id, usn, file_reference, file_name, reason_mask
        )
        return cls(
            id=record_id,
            volume=volume,
            journal_id=journal_id,
            usn=usn,
            timestamp=timestamp,
            reason_mask=reason_mask,
            reason_flags=reason_flags,
            change_type=change_type,
            file_reference_number=file_reference,
            parent_file_reference_number=parent_reference,
            file_name=file_name,
            path=path,
            is_directory=_bool_value(data.get("is_directory")) or bool(_int_value(data.get("file_attributes"), 0) & FILE_ATTRIBUTE_DIRECTORY),
            source_info=_int_value(data.get("source_info"), 0),
            security_id=_int_value(data.get("security_id"), 0),
            file_attributes=_int_value(data.get("file_attributes"), 0),
            major_version=_int_value(data.get("major_version"), 2),
            minor_version=_int_value(data.get("minor_version"), 0),
            summary=summary,
            confidence=confidence,
            severity="Clean",
            risk_score=0,
            parse_warnings=_dedupe(warnings),
            raw_reference=dict(data.get("raw_reference", {})) if isinstance(data.get("raw_reference"), Mapping) else {},
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata"), Mapping) else {},
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "volume": self.volume,
            "journal_id": self.journal_id,
            "usn": self.usn,
            "timestamp": self.timestamp,
            "reason_mask": self.reason_mask,
            "reason_flags": list(self.reason_flags),
            "change_type": self.change_type,
            "file_reference_number": self.file_reference_number,
            "parent_file_reference_number": self.parent_file_reference_number,
            "file_name": self.file_name,
            "path": self.path,
            "is_directory": self.is_directory,
            "source_info": self.source_info,
            "security_id": self.security_id,
            "file_attributes": self.file_attributes,
            "major_version": self.major_version,
            "minor_version": self.minor_version,
            "summary": self.summary,
            "confidence": self.confidence,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "parse_warnings": list(self.parse_warnings),
            "raw_reference": dict(self.raw_reference),
            "metadata": dict(self.metadata),
        }


@dataclass
class UsnJournalDelta:
    volume: str
    journal_id: int
    start_usn: int
    next_usn: int
    records: list[UsnChangeRecord] = field(default_factory=list)
    status: str = "Collected"
    detail: str = ""
    collected_at: str = field(default_factory=utc_now_iso)
    truncated: bool = False
    parse_warnings: list[str] = field(default_factory=list)
    checkpoint_before: UsnJournalCheckpoint | None = None
    checkpoint_after: UsnJournalCheckpoint | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "volume": self.volume,
            "journal_id": self.journal_id,
            "start_usn": self.start_usn,
            "next_usn": self.next_usn,
            "record_count": len(self.records),
            "records": [record.to_dict() for record in self.records],
            "status": self.status,
            "detail": self.detail,
            "collected_at": self.collected_at,
            "truncated": self.truncated,
            "parse_warnings": list(self.parse_warnings),
            "checkpoint_before": self.checkpoint_before.to_dict() if self.checkpoint_before else None,
            "checkpoint_after": self.checkpoint_after.to_dict() if self.checkpoint_after else None,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "UsnJournalDelta":
        before_data = data.get("checkpoint_before")
        after_data = data.get("checkpoint_after")
        before = UsnJournalCheckpoint.from_dict(before_data) if isinstance(before_data, Mapping) else None
        after = UsnJournalCheckpoint.from_dict(after_data) if isinstance(after_data, Mapping) else None
        records = [
            UsnChangeRecord.from_dict(item)
            for item in data.get("records", [])
            if isinstance(item, Mapping)
        ] if isinstance(data.get("records", []), list) else []
        volume_text = _optional_text(data.get("volume")) or (before.volume if before else after.volume if after else "?:")
        try:
            volume = normalize_volume(volume_text)
        except ValueError:
            volume = volume_text
        return cls(
            volume=volume,
            journal_id=_int_value(data.get("journal_id"), before.journal_id if before else 0),
            start_usn=_int_value(data.get("start_usn"), before.next_usn if before else 0),
            next_usn=_int_value(data.get("next_usn"), after.next_usn if after else 0),
            records=records,
            status=_optional_text(data.get("status")) or "Collected",
            detail=_optional_text(data.get("detail")),
            collected_at=_optional_text(data.get("collected_at")) or utc_now_iso(),
            truncated=_bool_value(data.get("truncated")),
            parse_warnings=_string_list(data.get("parse_warnings")),
            checkpoint_before=before,
            checkpoint_after=after,
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata"), Mapping) else {},
        )


@dataclass(frozen=True)
class UsnOperationResult:
    status: str
    detail: str
    checkpoint: UsnJournalCheckpoint | None = None
    delta: UsnJournalDelta | None = None
    guidance: str = ""
    error_code: int | None = None

    @property
    def succeeded(self) -> bool:
        return self.status in {"Checkpoint ready", "Collected", "No changes", "Partial"}


class _UsnApi(Protocol):
    def query(self, volume: str) -> UsnJournalCheckpoint: ...

    def read(
        self,
        volume: str,
        start_usn: int,
        stop_usn: int,
        journal_id: int,
        *,
        reason_mask: int,
        max_records: int,
        max_batches: int,
        buffer_size: int,
        resolve_paths: bool,
    ) -> tuple[list[dict[str, Any]], int, bool, list[str]]: ...


class UsnJournalProvider:
    def __init__(self, api: _UsnApi | None = None, platform: str | None = None) -> None:
        self._api = api
        self.platform = platform or os.name

    def parse_fixture(self, path: Path) -> UsnOperationResult:
        try:
            payload = json.loads(path.read_text(encoding="utf-8-sig"))
        except OSError as exc:
            return UsnOperationResult("Failed", f"Could not read USN fixture: {exc}")
        except json.JSONDecodeError as exc:
            return UsnOperationResult("Failed", f"Malformed USN fixture JSON: {exc}")
        if not isinstance(payload, Mapping):
            return UsnOperationResult("Failed", "USN fixture root must be a JSON object.")
        return self.parse_fixture_payload(payload)

    def parse_fixture_payload(self, payload: Mapping[str, object]) -> UsnOperationResult:
        if payload.get("schema") != USN_FIXTURE_SCHEMA:
            return UsnOperationResult("Unsupported", "Unknown or missing USN fixture schema.")
        before_data = payload.get("checkpoint_before")
        after_data = payload.get("checkpoint_after")
        if not isinstance(before_data, Mapping):
            return UsnOperationResult("Failed", "USN fixture is missing checkpoint_before.")
        before = UsnJournalCheckpoint.from_dict(before_data)
        after = UsnJournalCheckpoint.from_dict(after_data) if isinstance(after_data, Mapping) else before
        warnings = _string_list(payload.get("parse_warnings"))
        reset_reason = ""
        if before.journal_id != after.journal_id:
            reset_reason = "Journal ID changed; the previous checkpoint cannot provide continuous history."
        elif after.next_usn < before.next_usn:
            reset_reason = "Journal cursor moved backwards; continuous history cannot be proven."
        elif before.next_usn < after.minimum_readable_usn:
            reset_reason = "The saved cursor is below the retained journal range; some changes may be missing."
        if reset_reason:
            warnings.append(reset_reason)
            delta = UsnJournalDelta(
                volume=before.volume,
                journal_id=after.journal_id,
                start_usn=before.next_usn,
                next_usn=after.next_usn,
                status="Reset required",
                detail=f"{reset_reason} Create a new checkpoint before collecting further changes.",
                parse_warnings=_dedupe(warnings),
                checkpoint_before=before,
                checkpoint_after=after,
            )
            return UsnOperationResult("Reset required", delta.detail, checkpoint=after, delta=delta)
        raw_records = payload.get("records", [])
        records = [
            UsnChangeRecord.from_dict({**dict(item), "volume": item.get("volume", before.volume), "journal_id": item.get("journal_id", before.journal_id)})
            for item in raw_records
            if isinstance(item, Mapping)
        ] if isinstance(raw_records, list) else []
        if not isinstance(raw_records, list):
            warnings.append("USN fixture records must be a list.")
        truncated = _bool_value(payload.get("truncated"))
        status = _optional_text(payload.get("status")) or ("Partial" if truncated else "Collected" if records else "No changes")
        detail = _optional_text(payload.get("detail")) or _delta_detail(status, len(records), before.volume)
        delta = UsnJournalDelta(
            volume=before.volume,
            journal_id=before.journal_id,
            start_usn=before.next_usn,
            next_usn=after.next_usn,
            records=records,
            status=status,
            detail=detail,
            collected_at=_optional_text(payload.get("collected_at")) or utc_now_iso(),
            truncated=truncated,
            parse_warnings=_dedupe(warnings),
            checkpoint_before=before,
            checkpoint_after=after,
            metadata=dict(payload.get("metadata", {})) if isinstance(payload.get("metadata"), Mapping) else {},
        )
        return UsnOperationResult(status, detail, checkpoint=after, delta=delta)

    def query_checkpoint(self, volume: str) -> UsnOperationResult:
        if self.platform != "nt":
            return UsnOperationResult("Unsupported", "USN Change Journal collection is available only on Windows NTFS volumes.")
        try:
            normalized_volume = normalize_volume(volume)
            checkpoint = self._live_api().query(normalized_volume)
        except ValueError as exc:
            return UsnOperationResult("Unsupported", str(exc))
        except OSError as exc:
            return _operation_error("query the USN Change Journal", exc)
        except Exception as exc:
            return UsnOperationResult("Failed", f"Could not query the USN Change Journal: {exc}")
        return UsnOperationResult(
            "Checkpoint ready",
            f"Recorded {normalized_volume} journal cursor {checkpoint.next_usn} without changing the journal.",
            checkpoint=checkpoint,
        )

    def read_since(
        self,
        checkpoint: UsnJournalCheckpoint,
        *,
        reason_mask: int = DEFAULT_REASON_MASK,
        max_records: int = 1000,
        max_batches: int = 8,
        buffer_size: int = 64 * 1024,
        resolve_paths: bool = True,
    ) -> UsnOperationResult:
        if self.platform != "nt":
            return UsnOperationResult("Unsupported", "USN Change Journal collection is available only on Windows NTFS volumes.")
        try:
            volume = normalize_volume(checkpoint.volume)
            current = self._live_api().query(volume)
        except ValueError as exc:
            return UsnOperationResult("Unsupported", str(exc))
        except OSError as exc:
            return _operation_error("query the current USN Change Journal", exc)
        except Exception as exc:
            return UsnOperationResult("Failed", f"Could not query the current USN Change Journal: {exc}")

        if checkpoint.journal_id != current.journal_id:
            detail = "The journal identifier changed, so continuous history from the saved checkpoint cannot be proven."
            delta = UsnJournalDelta(
                volume=volume,
                journal_id=current.journal_id,
                start_usn=checkpoint.next_usn,
                next_usn=current.next_usn,
                status="Reset required",
                detail=detail,
                parse_warnings=["Journal ID mismatch detected before reading records."],
                checkpoint_before=checkpoint,
                checkpoint_after=current,
            )
            return UsnOperationResult("Reset required", detail, checkpoint=current, delta=delta)
        if checkpoint.next_usn < current.minimum_readable_usn:
            detail = "The saved USN is older than the journal's retained range; some file changes may be missing."
            delta = UsnJournalDelta(
                volume=volume,
                journal_id=current.journal_id,
                start_usn=checkpoint.next_usn,
                next_usn=current.next_usn,
                status="Reset required",
                detail=detail,
                parse_warnings=["Saved cursor is below the current minimum readable USN."],
                checkpoint_before=checkpoint,
                checkpoint_after=current,
            )
            return UsnOperationResult("Reset required", detail, checkpoint=current, delta=delta)
        if checkpoint.next_usn > current.next_usn:
            detail = "The saved USN is ahead of the current journal cursor; the checkpoint is not compatible with this journal state."
            return UsnOperationResult("Reset required", detail, checkpoint=current)

        try:
            raw_records, next_usn, truncated, warnings = self._live_api().read(
                volume,
                checkpoint.next_usn,
                current.next_usn,
                current.journal_id,
                reason_mask=reason_mask,
                max_records=max(1, min(int(max_records), 10000)),
                max_batches=max(1, min(int(max_batches), 32)),
                buffer_size=max(4096, min(int(buffer_size), 256 * 1024)),
                resolve_paths=bool(resolve_paths),
            )
        except OSError as exc:
            error_result = _operation_error("read the USN Change Journal", exc)
            if error_result.status == "Reset required":
                delta = UsnJournalDelta(
                    volume=volume,
                    journal_id=current.journal_id,
                    start_usn=checkpoint.next_usn,
                    next_usn=current.next_usn,
                    status="Reset required",
                    detail=error_result.detail,
                    parse_warnings=["Windows reported that the saved journal entry is no longer readable."],
                    checkpoint_before=checkpoint,
                    checkpoint_after=current,
                )
                return UsnOperationResult(
                    error_result.status,
                    error_result.detail,
                    checkpoint=current,
                    delta=delta,
                    guidance=error_result.guidance,
                    error_code=error_result.error_code,
                )
            return error_result
        except Exception as exc:
            return UsnOperationResult("Failed", f"Could not read the USN Change Journal: {exc}")

        records = [UsnChangeRecord.from_dict(item) for item in raw_records]
        status = "Partial" if truncated else "Collected" if records else "No changes"
        checkpoint_after = UsnJournalCheckpoint.create(
            volume,
            current.journal_id,
            next_usn,
            first_usn=current.first_usn,
            lowest_valid_usn=current.lowest_valid_usn,
            max_usn=current.max_usn,
            maximum_size=current.maximum_size,
            allocation_delta=current.allocation_delta,
            status="Partial" if truncated else "Ready",
            metadata=current.metadata,
        )
        detail = _delta_detail(status, len(records), volume)
        delta = UsnJournalDelta(
            volume=volume,
            journal_id=current.journal_id,
            start_usn=checkpoint.next_usn,
            next_usn=next_usn,
            records=records,
            status=status,
            detail=detail,
            truncated=truncated,
            parse_warnings=_dedupe(warnings),
            checkpoint_before=checkpoint,
            checkpoint_after=checkpoint_after,
            metadata={"reason_mask": reason_mask, "path_resolution_requested": bool(resolve_paths)},
        )
        guidance = "Run another bounded read to continue from the saved cursor." if truncated else ""
        return UsnOperationResult(status, detail, checkpoint=checkpoint_after, delta=delta, guidance=guidance)

    def _live_api(self) -> _UsnApi:
        if self._api is None:
            self._api = _WindowsUsnApi()
        return self._api


def parse_usn_record_buffer(
    data: bytes,
    *,
    volume: str,
    journal_id: int,
    path_resolver: Callable[[int, int], str | None] | None = None,
) -> tuple[int, list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    if len(data) < 8:
        return 0, [], ["USN output buffer is shorter than the next-USN header."]
    next_usn = struct.unpack_from("<q", data, 0)[0]
    records: list[dict[str, Any]] = []
    offset = 8
    while offset < len(data):
        remaining = len(data) - offset
        if remaining < 8:
            warnings.append(f"Ignored {remaining} trailing byte(s) after the last USN record.")
            break
        record_length, major_version, minor_version = struct.unpack_from("<IHH", data, offset)
        if record_length < 60:
            warnings.append(f"Invalid USN record length {record_length} at buffer offset {offset}.")
            break
        if offset + record_length > len(data):
            warnings.append(f"Truncated USN record at buffer offset {offset}.")
            break
        if major_version != 2:
            warnings.append(f"Skipped unsupported USN record version {major_version}.{minor_version}.")
            offset += record_length
            continue
        (
            _,
            _,
            _,
            file_reference,
            parent_reference,
            usn,
            filetime,
            reason_mask,
            source_info,
            security_id,
            file_attributes,
            file_name_length,
            file_name_offset,
        ) = struct.unpack_from("<IHHQQqqIIIIHH", data, offset)
        name_end = file_name_offset + file_name_length
        record_warnings: list[str] = []
        if file_name_offset < 60 or name_end > record_length:
            file_name = ""
            record_warnings.append("Invalid file-name bounds in USN record.")
        else:
            file_name_bytes = data[offset + file_name_offset : offset + name_end]
            file_name = file_name_bytes.decode("utf-16-le", errors="replace")
            if "\ufffd" in file_name:
                record_warnings.append("USN file name contained invalid UTF-16 data.")
        path = None
        if path_resolver and not (reason_mask & (0x00000200 | 0x00001000)):
            try:
                path = path_resolver(file_reference, reason_mask)
            except OSError:
                path = None
        timestamp = filetime_to_iso(filetime)
        if not timestamp:
            record_warnings.append("Invalid or missing USN FILETIME timestamp.")
        records.append(
            {
                "volume": volume,
                "journal_id": journal_id,
                "usn": usn,
                "timestamp": timestamp,
                "reason_mask": reason_mask,
                "reason_flags": reason_flags_from_mask(reason_mask),
                "file_reference_number": f"0x{file_reference:016x}",
                "parent_file_reference_number": f"0x{parent_reference:016x}",
                "file_name": file_name,
                "path": path,
                "source_info": source_info,
                "security_id": security_id,
                "file_attributes": file_attributes,
                "is_directory": bool(file_attributes & FILE_ATTRIBUTE_DIRECTORY),
                "major_version": major_version,
                "minor_version": minor_version,
                "parse_warnings": record_warnings,
                "raw_reference": {
                    "record_length": record_length,
                    "buffer_offset": offset,
                    "file_name_offset": file_name_offset,
                    "file_name_length": file_name_length,
                },
                "metadata": {"path_resolution": "current_file_id" if path else "unresolved"},
            }
        )
        offset += record_length
    return next_usn, records, _dedupe(warnings)


def reason_flags_from_mask(reason_mask: int) -> list[str]:
    return [name for flag, name in USN_REASON_FLAGS.items() if int(reason_mask) & flag]


def change_type_from_reasons(reason_flags: Iterable[str]) -> str:
    reasons = set(reason_flags)
    for reason, change_type in (
        ("file_create", "created"),
        ("file_delete", "deleted"),
        ("rename_old_name", "renamed_from"),
        ("rename_new_name", "renamed_to"),
        ("security_change", "permissions_changed"),
    ):
        if reason in reasons:
            return change_type
    if reasons & {
        "data_overwrite",
        "data_extend",
        "data_truncation",
        "named_data_overwrite",
        "named_data_extend",
        "named_data_truncation",
        "stream_change",
    }:
        return "modified"
    if reasons & {"basic_info_change", "extended_attributes_change", "indexable_change"}:
        return "metadata_changed"
    if reasons == {"close"}:
        return "closed"
    return "changed"


def change_summary(change_type: str, target: str) -> str:
    label = {
        "created": "File created",
        "deleted": "File deleted",
        "renamed_from": "File renamed from",
        "renamed_to": "File renamed to",
        "modified": "File content changed",
        "permissions_changed": "File permissions changed",
        "metadata_changed": "File metadata changed",
        "closed": "File handle closed",
        "changed": "File changed",
    }.get(change_type, "File changed")
    return f"{label}: {target}"


def filetime_to_iso(filetime: int) -> str:
    if filetime <= 0:
        return ""
    try:
        value = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=filetime // 10)
    except (OverflowError, ValueError):
        return ""
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_volume(value: str) -> str:
    match = re.match(r"^\s*([A-Za-z]):(?:[\\/]?.*)?$", str(value or ""))
    if not match:
        raise ValueError("USN collection currently requires a drive-letter volume such as C:.")
    return f"{match.group(1).upper()}:"


class _UsnJournalDataV0(ctypes.Structure):
    _fields_ = [
        ("UsnJournalID", ctypes.c_ulonglong),
        ("FirstUsn", ctypes.c_longlong),
        ("NextUsn", ctypes.c_longlong),
        ("LowestValidUsn", ctypes.c_longlong),
        ("MaxUsn", ctypes.c_longlong),
        ("MaximumSize", ctypes.c_ulonglong),
        ("AllocationDelta", ctypes.c_ulonglong),
    ]


class _ReadUsnJournalDataV0(ctypes.Structure):
    _fields_ = [
        ("StartUsn", ctypes.c_longlong),
        ("ReasonMask", wintypes.DWORD),
        ("ReturnOnlyOnClose", wintypes.DWORD),
        ("Timeout", ctypes.c_ulonglong),
        ("BytesToWaitFor", ctypes.c_ulonglong),
        ("UsnJournalID", ctypes.c_ulonglong),
    ]


class _FileId128(ctypes.Structure):
    _fields_ = [("Identifier", ctypes.c_ubyte * 16)]


class _FileIdDescriptorUnion(ctypes.Union):
    _fields_ = [
        ("FileId", ctypes.c_longlong),
        ("ObjectId", ctypes.c_ubyte * 16),
        ("ExtendedFileId", _FileId128),
    ]


class _FileIdDescriptor(ctypes.Structure):
    _anonymous_ = ("Identifier",)
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("Type", ctypes.c_int),
        ("Identifier", _FileIdDescriptorUnion),
    ]


class _WindowsUsnApi:
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    FILE_ID_TYPE = 0

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError(ERROR_NOT_SUPPORTED, "Windows USN APIs are unavailable on this platform.")
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_functions()

    def query(self, volume: str) -> UsnJournalCheckpoint:
        volume = normalize_volume(volume)
        filesystem = self._filesystem_name(volume)
        if filesystem.casefold() != "ntfs":
            raise OSError(ERROR_NOT_SUPPORTED, f"{volume} uses {filesystem or 'an unknown filesystem'}; this provider currently supports NTFS only.")
        with self._volume_handle(volume) as handle:
            return self._query_handle(handle, volume, filesystem)

    def read(
        self,
        volume: str,
        start_usn: int,
        stop_usn: int,
        journal_id: int,
        *,
        reason_mask: int,
        max_records: int,
        max_batches: int,
        buffer_size: int,
        resolve_paths: bool,
    ) -> tuple[list[dict[str, Any]], int, bool, list[str]]:
        volume = normalize_volume(volume)
        records: list[dict[str, Any]] = []
        warnings: list[str] = []
        cursor = int(start_usn)
        with self._volume_handle(volume) as handle:
            for _ in range(max_batches):
                if cursor >= stop_usn or len(records) >= max_records:
                    break
                request = _ReadUsnJournalDataV0(
                    StartUsn=cursor,
                    ReasonMask=reason_mask,
                    ReturnOnlyOnClose=0,
                    Timeout=0,
                    BytesToWaitFor=0,
                    UsnJournalID=journal_id,
                )
                output = ctypes.create_string_buffer(buffer_size)
                returned = wintypes.DWORD()
                ok = self.kernel32.DeviceIoControl(
                    handle,
                    FSCTL_READ_USN_JOURNAL,
                    ctypes.byref(request),
                    ctypes.sizeof(request),
                    output,
                    buffer_size,
                    ctypes.byref(returned),
                    None,
                )
                if not ok:
                    self._raise_last_error("FSCTL_READ_USN_JOURNAL")
                batch = bytes(output.raw[: returned.value])
                resolver = (lambda file_reference, _reason: self._resolve_file_path(handle, file_reference)) if resolve_paths else None
                batch_next, batch_records, batch_warnings = parse_usn_record_buffer(
                    batch,
                    volume=volume,
                    journal_id=journal_id,
                    path_resolver=resolver,
                )
                warnings.extend(batch_warnings)
                records.extend(record for record in batch_records if _int_value(record.get("usn"), 0) < stop_usn)
                if any(_fatal_usn_buffer_warning(warning) for warning in batch_warnings):
                    warnings.append("The checkpoint was not advanced because the returned USN buffer was not fully parseable.")
                    break
                if batch_next <= cursor:
                    if batch_next < cursor:
                        warnings.append("USN read cursor moved backwards; collection stopped.")
                    break
                if batch_next >= stop_usn:
                    cursor = stop_usn
                    break
                cursor = batch_next
        truncated = cursor < stop_usn
        if truncated:
            warnings.append("Bounded USN read stopped before the queried end cursor; resume from the saved checkpoint.")
        return records, cursor, truncated, _dedupe(warnings)

    def _query_handle(self, handle: wintypes.HANDLE, volume: str, filesystem: str) -> UsnJournalCheckpoint:
        output = _UsnJournalDataV0()
        returned = wintypes.DWORD()
        ok = self.kernel32.DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            ctypes.byref(output),
            ctypes.sizeof(output),
            ctypes.byref(returned),
            None,
        )
        if not ok:
            self._raise_last_error("FSCTL_QUERY_USN_JOURNAL")
        return UsnJournalCheckpoint.create(
            volume,
            output.UsnJournalID,
            output.NextUsn,
            first_usn=output.FirstUsn,
            lowest_valid_usn=output.LowestValidUsn,
            max_usn=output.MaxUsn,
            maximum_size=output.MaximumSize,
            allocation_delta=output.AllocationDelta,
            metadata={"filesystem": filesystem, "adapter": "DeviceIoControl", "access": "read_only"},
        )

    @contextmanager
    def _volume_handle(self, volume: str):
        handle = self.kernel32.CreateFileW(
            f"\\\\.\\{volume}",
            self.GENERIC_READ,
            self.FILE_SHARE_READ | self.FILE_SHARE_WRITE | self.FILE_SHARE_DELETE,
            None,
            self.OPEN_EXISTING,
            0,
            None,
        )
        if _invalid_handle(handle):
            self._raise_last_error(f"Open volume {volume}")
        try:
            yield handle
        finally:
            self.kernel32.CloseHandle(handle)

    def _filesystem_name(self, volume: str) -> str:
        filesystem = ctypes.create_unicode_buffer(64)
        ok = self.kernel32.GetVolumeInformationW(
            f"{volume}\\",
            None,
            0,
            None,
            None,
            None,
            filesystem,
            len(filesystem),
        )
        if not ok:
            self._raise_last_error(f"Get filesystem for {volume}")
        return filesystem.value

    def _resolve_file_path(self, volume_handle: wintypes.HANDLE, file_reference: int) -> str | None:
        descriptor = _FileIdDescriptor()
        descriptor.dwSize = ctypes.sizeof(_FileIdDescriptor)
        descriptor.Type = self.FILE_ID_TYPE
        descriptor.FileId = file_reference if file_reference < (1 << 63) else file_reference - (1 << 64)
        file_handle = self.kernel32.OpenFileById(
            volume_handle,
            ctypes.byref(descriptor),
            0,
            self.FILE_SHARE_READ | self.FILE_SHARE_WRITE | self.FILE_SHARE_DELETE,
            None,
            self.FILE_FLAG_BACKUP_SEMANTICS,
        )
        if _invalid_handle(file_handle):
            return None
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            length = self.kernel32.GetFinalPathNameByHandleW(file_handle, buffer, len(buffer), 0)
            if not length or length >= len(buffer):
                return None
            return _normalize_final_path(buffer.value)
        finally:
            self.kernel32.CloseHandle(file_handle)

    def _configure_functions(self) -> None:
        self.kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        self.kernel32.CreateFileW.restype = wintypes.HANDLE
        self.kernel32.DeviceIoControl.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        self.kernel32.DeviceIoControl.restype = wintypes.BOOL
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.kernel32.GetVolumeInformationW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        self.kernel32.GetVolumeInformationW.restype = wintypes.BOOL
        self.kernel32.OpenFileById.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FileIdDescriptor),
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        self.kernel32.OpenFileById.restype = wintypes.HANDLE
        self.kernel32.GetFinalPathNameByHandleW.argtypes = [
            wintypes.HANDLE,
            wintypes.LPWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        self.kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD

    @staticmethod
    def _raise_last_error(operation: str) -> None:
        code = ctypes.get_last_error()
        message = ctypes.FormatError(code).strip()
        error = OSError(code, f"{operation} failed: {message}")
        error.winerror = code  # type: ignore[attr-defined]
        raise error


def _operation_error(operation: str, exc: OSError) -> UsnOperationResult:
    code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
    if code == ERROR_ACCESS_DENIED:
        return UsnOperationResult(
            "Permission limited",
            f"Could not {operation}: administrator access is required by Windows for change-journal operations.",
            guidance="IronShield will not elevate itself. Restart it explicitly as an administrator only if local policy permits.",
            error_code=code,
        )
    if code == ERROR_JOURNAL_NOT_ACTIVE:
        return UsnOperationResult(
            "Unsupported",
            "The selected NTFS volume does not have an active USN Change Journal.",
            guidance="IronShield does not create or enable journals; leave that decision to Windows or the endpoint administrator.",
            error_code=code,
        )
    if code in {ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED}:
        return UsnOperationResult("Unsupported", str(exc), error_code=code)
    if code in {ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED}:
        return UsnOperationResult(
            "Reset required",
            f"Could not {operation} because the journal changed or the saved entry was deleted.",
            guidance="Create a new checkpoint and record the resulting evidence gap.",
            error_code=code,
        )
    return UsnOperationResult("Failed", f"Could not {operation}: {exc}", error_code=code)


def _delta_detail(status: str, count: int, volume: str) -> str:
    if status == "No changes":
        return f"No matching file changes were recorded on {volume} after the saved checkpoint."
    if status == "Partial":
        return f"Collected {count} file change record(s) from {volume}; more records remain for a later bounded read."
    return f"Collected {count} file change record(s) from {volume}."


def _normalize_final_path(value: str) -> str:
    if value.startswith("\\\\?\\UNC\\"):
        return "\\\\" + value[8:]
    if value.startswith("\\\\?\\"):
        return value[4:]
    return value


def _invalid_handle(handle: object) -> bool:
    value = ctypes.cast(handle, ctypes.c_void_p).value if handle is not None else None
    return value in {None, ctypes.c_void_p(-1).value}


def _reference_text(value: object) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, int):
        return f"0x{value:016x}"
    text = str(value).strip()
    return text


def _int_value(value: object, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def _bool_value(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().casefold() in {"1", "true", "yes", "on"}


def _optional_text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _string_list(value: object) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item)]
    if value in (None, ""):
        return []
    return [str(value)]


def _stable_id(*parts: object) -> str:
    joined = "|".join(str(part) for part in parts)
    return hashlib.sha256(joined.encode("utf-8", errors="ignore")).hexdigest()[:24]


def _dedupe(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if str(value)))


def _fatal_usn_buffer_warning(warning: str) -> bool:
    return str(warning).startswith(
        (
            "USN output buffer is shorter",
            "Invalid USN record length",
            "Truncated USN record",
            "Skipped unsupported USN record version",
            "Ignored ",
        )
    )
