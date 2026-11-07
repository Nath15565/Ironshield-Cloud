from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping

from ..models import utc_now_iso
from .canonical import canonical_hash, canonical_json, parse_canonical_json


POSTURE_SNAPSHOT_SCHEMA = "ironshield.posture.snapshot.v1"
POSTURE_AUDIT_SCHEMA = "ironshield.posture.change.v1"


class SettingState(str, Enum):
    ENABLED = "Enabled"
    DISABLED = "Disabled"
    CONFIGURED = "Configured"
    NOT_CONFIGURED = "Not configured"
    UNKNOWN = "Unknown"
    UNAVAILABLE = "Unavailable"
    NOT_APPLICABLE = "Not applicable"

    @property
    def known(self) -> bool:
        return self not in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}


class PostureSeverity(str, Enum):
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return {
            PostureSeverity.INFORMATIONAL: 0,
            PostureSeverity.LOW: 1,
            PostureSeverity.MEDIUM: 2,
            PostureSeverity.HIGH: 3,
            PostureSeverity.CRITICAL: 4,
        }[self]


class ChangeDirection(str, Enum):
    DEGRADATION = "Degradation"
    IMPROVEMENT = "Positive Improvement"
    NEUTRAL = "Neutral"
    COVERAGE = "Coverage"


class ChangeType(str, Enum):
    ADDED = "Added"
    REMOVED = "Removed"
    MODIFIED = "Modified"
    UNKNOWN = "Unknown value"
    SET_MEMBER_ADDED = "Member added"
    SET_MEMBER_REMOVED = "Member removed"


@dataclass(frozen=True)
class MachineContext:
    machine_name: str
    machine_id_hash: str
    architecture: str
    windows_caption: str
    windows_version: str
    windows_build: str
    boot_id: str
    boot_time: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "machine_name": self.machine_name,
            "machine_id_hash": self.machine_id_hash,
            "architecture": self.architecture,
            "windows_caption": self.windows_caption,
            "windows_version": self.windows_version,
            "windows_build": self.windows_build,
            "boot_id": self.boot_id,
            "boot_time": self.boot_time,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "MachineContext":
        return cls(*(str(value.get(key, "")) for key in (
            "machine_name", "machine_id_hash", "architecture", "windows_caption",
            "windows_version", "windows_build", "boot_id", "boot_time",
        )))


@dataclass(frozen=True)
class ProviderCoverage:
    monitor_id: str
    status: str
    detail: str = ""
    sources: tuple[str, ...] = ()
    collected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "monitor_id": self.monitor_id,
            "status": self.status,
            "detail": self.detail,
            "sources": list(self.sources),
            "collected_at": self.collected_at,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProviderCoverage":
        return cls(
            monitor_id=str(value.get("monitor_id", "")),
            status=str(value.get("status", "Unknown")),
            detail=str(value.get("detail", "")),
            sources=tuple(str(item) for item in value.get("sources", []) or []),
            collected_at=str(value.get("collected_at", utc_now_iso())),
        )


@dataclass(frozen=True)
class PostureSetting:
    setting_id: str
    component: str
    name: str
    state: SettingState
    value_json: str
    value_hash: str
    source: str
    explanation: str = ""
    recommended_action: str = "Review the setting with surrounding endpoint and policy context."
    confidence: str = "high"
    applicable: bool = True
    monitor_id: str = ""
    metadata_json: str = "{}"

    @classmethod
    def create(
        cls,
        setting_id: str,
        component: str,
        name: str,
        state: SettingState | str,
        value: Any,
        source: str,
        *,
        explanation: str = "",
        recommended_action: str = "Review the setting with surrounding endpoint and policy context.",
        confidence: str = "high",
        applicable: bool = True,
        monitor_id: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> "PostureSetting":
        state_value = state if isinstance(state, SettingState) else _enum_value(SettingState, state, SettingState.UNKNOWN)
        value_json = canonical_json(value)
        return cls(
            setting_id=str(setting_id),
            component=str(component),
            name=str(name),
            state=state_value,
            value_json=value_json,
            value_hash=canonical_hash(value),
            source=str(source),
            explanation=str(explanation),
            recommended_action=str(recommended_action),
            confidence=str(confidence),
            applicable=bool(applicable),
            monitor_id=str(monitor_id),
            metadata_json=canonical_json(metadata or {}),
        )

    @property
    def value(self) -> Any:
        return parse_canonical_json(self.value_json)

    @property
    def metadata(self) -> dict[str, Any]:
        value = parse_canonical_json(self.metadata_json)
        return dict(value) if isinstance(value, dict) else {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "setting_id": self.setting_id,
            "component": self.component,
            "name": self.name,
            "state": self.state.value,
            "value": self.value,
            "value_hash": self.value_hash,
            "source": self.source,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "confidence": self.confidence,
            "applicable": self.applicable,
            "monitor_id": self.monitor_id,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PostureSetting":
        raw = value.get("value")
        setting = cls.create(
            str(value.get("setting_id", "")),
            str(value.get("component", "")),
            str(value.get("name", value.get("setting_id", ""))),
            str(value.get("state", SettingState.UNKNOWN.value)),
            raw,
            str(value.get("source", "")),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "Review the setting with surrounding endpoint and policy context.")),
            confidence=str(value.get("confidence", "high")),
            applicable=bool(value.get("applicable", True)),
            monitor_id=str(value.get("monitor_id", "")),
            metadata=value.get("metadata") if isinstance(value.get("metadata"), Mapping) else {},
        )
        supplied_hash = str(value.get("value_hash", ""))
        if supplied_hash and supplied_hash != setting.value_hash:
            raise ValueError(f"Posture setting {setting.setting_id!r} has an invalid value hash.")
        return setting


@dataclass(frozen=True)
class PostureScoreDeduction:
    setting_id: str
    points: float
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {"setting_id": self.setting_id, "points": self.points, "explanation": self.explanation}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PostureScoreDeduction":
        return cls(str(value.get("setting_id", "")), float(value.get("points", 0)), str(value.get("explanation", "")))


@dataclass(frozen=True)
class PostureSnapshot:
    snapshot_id: str
    collected_at: str
    machine: MachineContext
    settings: tuple[PostureSetting, ...]
    provider_statuses: tuple[ProviderCoverage, ...]
    score: int
    coverage_percent: float
    known_weight: float
    applicable_weight: float
    deductions: tuple[PostureScoreDeduction, ...] = ()
    complete: bool = True
    cancelled: bool = False
    schema: str = POSTURE_SNAPSHOT_SCHEMA

    @classmethod
    def create(
        cls,
        machine: MachineContext,
        settings: Iterable[PostureSetting],
        provider_statuses: Iterable[ProviderCoverage],
        score: int,
        coverage_percent: float,
        known_weight: float,
        applicable_weight: float,
        deductions: Iterable[PostureScoreDeduction] = (),
        *,
        collected_at: str | None = None,
        complete: bool = True,
        cancelled: bool = False,
    ) -> "PostureSnapshot":
        timestamp = collected_at or utc_now_iso()
        ordered_settings = tuple(sorted(settings, key=lambda item: item.setting_id.casefold()))
        ordered_statuses = tuple(sorted(provider_statuses, key=lambda item: item.monitor_id.casefold()))
        ordered_deductions = tuple(sorted(deductions, key=lambda item: item.setting_id.casefold()))
        normalized_score = max(0, min(100, int(score)))
        normalized_coverage = max(0.0, min(100.0, round(float(coverage_percent), 2)))
        unsigned = {
            "schema": POSTURE_SNAPSHOT_SCHEMA,
            "collected_at": timestamp,
            "machine": machine.to_dict(),
            "settings": [item.to_dict() for item in ordered_settings],
            "provider_statuses": [item.to_dict() for item in ordered_statuses],
            "score": normalized_score,
            "coverage_percent": normalized_coverage,
            "known_weight": float(known_weight),
            "applicable_weight": float(applicable_weight),
            "deductions": [item.to_dict() for item in ordered_deductions],
            "complete": bool(complete),
            "cancelled": bool(cancelled),
        }
        return cls(
            snapshot_id=canonical_hash(unsigned),
            collected_at=timestamp,
            machine=machine,
            settings=ordered_settings,
            provider_statuses=ordered_statuses,
            score=normalized_score,
            coverage_percent=normalized_coverage,
            known_weight=float(known_weight),
            applicable_weight=float(applicable_weight),
            deductions=ordered_deductions,
            complete=bool(complete),
            cancelled=bool(cancelled),
        )

    @property
    def setting_map(self) -> dict[str, PostureSetting]:
        return {item.setting_id: item for item in self.settings}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "snapshot_id": self.snapshot_id,
            "collected_at": self.collected_at,
            "machine": self.machine.to_dict(),
            "settings": [item.to_dict() for item in self.settings],
            "provider_statuses": [item.to_dict() for item in self.provider_statuses],
            "score": self.score,
            "coverage_percent": self.coverage_percent,
            "known_weight": self.known_weight,
            "applicable_weight": self.applicable_weight,
            "deductions": [item.to_dict() for item in self.deductions],
            "complete": self.complete,
            "cancelled": self.cancelled,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PostureSnapshot":
        if str(value.get("schema", POSTURE_SNAPSHOT_SCHEMA)) != POSTURE_SNAPSHOT_SCHEMA:
            raise ValueError("Unsupported posture snapshot schema.")
        machine_value = value.get("machine", {})
        snapshot = cls(
            snapshot_id=str(value.get("snapshot_id", value.get("id", ""))),
            collected_at=str(value.get("collected_at", value.get("timestamp", utc_now_iso()))),
            machine=MachineContext.from_dict(machine_value if isinstance(machine_value, Mapping) else {}),
            settings=tuple(PostureSetting.from_dict(item) for item in value.get("settings", []) if isinstance(item, Mapping)),
            provider_statuses=tuple(ProviderCoverage.from_dict(item) for item in value.get("provider_statuses", []) if isinstance(item, Mapping)),
            score=int(value.get("score", 0)),
            coverage_percent=float(value.get("coverage_percent", 0)),
            known_weight=float(value.get("known_weight", 0)),
            applicable_weight=float(value.get("applicable_weight", 0)),
            deductions=tuple(PostureScoreDeduction.from_dict(item) for item in value.get("deductions", []) if isinstance(item, Mapping)),
            complete=bool(value.get("complete", True)),
            cancelled=bool(value.get("cancelled", False)),
            schema=POSTURE_SNAPSHOT_SCHEMA,
        )
        if not snapshot.snapshot_id:
            raise ValueError("Posture snapshot is missing snapshot_id.")
        hash_fields = (
            "schema",
            "collected_at",
            "machine",
            "settings",
            "provider_statuses",
            "score",
            "coverage_percent",
            "known_weight",
            "applicable_weight",
            "deductions",
            "complete",
            "cancelled",
        )
        unsigned = {key: value[key] for key in hash_fields if key in value}
        if canonical_hash(unsigned) != snapshot.snapshot_id:
            raise ValueError("Posture snapshot ID does not match its immutable content.")
        return snapshot


@dataclass(frozen=True)
class PostureChange:
    change_id: str
    detected_at: str
    snapshot_before_id: str
    snapshot_after_id: str
    setting_id: str
    component: str
    name: str
    change_type: ChangeType
    old_state: SettingState
    new_state: SettingState
    old_value_json: str
    new_value_json: str
    source: str
    severity: PostureSeverity
    direction: ChangeDirection
    explanation: str
    recommended_action: str
    correlation_id: str = ""
    related_change_ids: tuple[str, ...] = ()

    @property
    def old_value(self) -> Any:
        return parse_canonical_json(self.old_value_json)

    @property
    def new_value(self) -> Any:
        return parse_canonical_json(self.new_value_json)

    def to_dict(self) -> dict[str, Any]:
        return {
            "change_id": self.change_id,
            "detected_at": self.detected_at,
            "snapshot_before_id": self.snapshot_before_id,
            "snapshot_after_id": self.snapshot_after_id,
            "setting_id": self.setting_id,
            "component": self.component,
            "name": self.name,
            "change_type": self.change_type.value,
            "old_state": self.old_state.value,
            "new_state": self.new_state.value,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "source": self.source,
            "severity": self.severity.value,
            "direction": self.direction.value,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "correlation_id": self.correlation_id,
            "related_change_ids": list(self.related_change_ids),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PostureChange":
        return cls(
            change_id=str(value.get("change_id", value.get("id", ""))),
            detected_at=str(value.get("detected_at", value.get("timestamp", utc_now_iso()))),
            snapshot_before_id=str(value.get("snapshot_before_id", "")),
            snapshot_after_id=str(value.get("snapshot_after_id", "")),
            setting_id=str(value.get("setting_id", "")),
            component=str(value.get("component", "")),
            name=str(value.get("name", value.get("setting_id", ""))),
            change_type=_enum_value(ChangeType, value.get("change_type"), ChangeType.MODIFIED),
            old_state=_enum_value(SettingState, value.get("old_state"), SettingState.UNKNOWN),
            new_state=_enum_value(SettingState, value.get("new_state"), SettingState.UNKNOWN),
            old_value_json=canonical_json(value.get("old_value")),
            new_value_json=canonical_json(value.get("new_value")),
            source=str(value.get("source", "")),
            severity=_enum_value(PostureSeverity, value.get("severity"), PostureSeverity.INFORMATIONAL),
            direction=_enum_value(ChangeDirection, value.get("direction"), ChangeDirection.NEUTRAL),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
            correlation_id=str(value.get("correlation_id", "")),
            related_change_ids=tuple(str(item) for item in value.get("related_change_ids", []) or []),
        )


@dataclass(frozen=True)
class PostureAuditEntry:
    audit_id: str
    timestamp: str
    change: PostureChange
    schema: str = POSTURE_AUDIT_SCHEMA

    @classmethod
    def from_change(cls, change: PostureChange) -> "PostureAuditEntry":
        return cls(audit_id=change.change_id, timestamp=change.detected_at, change=change)

    def to_dict(self) -> dict[str, Any]:
        payload = self.change.to_dict()
        return {"schema": self.schema, "audit_id": self.audit_id, "timestamp": self.timestamp, **payload}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PostureAuditEntry":
        change = PostureChange.from_dict(value)
        return cls(str(value.get("audit_id", change.change_id)), str(value.get("timestamp", change.detected_at)), change)


@dataclass(frozen=True)
class MonitorResult:
    monitor_id: str
    settings: tuple[PostureSetting, ...]
    coverage: ProviderCoverage

    @classmethod
    def create(cls, monitor_id: str, settings: Iterable[PostureSetting], status: str, detail: str = "", sources: Iterable[str] = ()) -> "MonitorResult":
        return cls(str(monitor_id), tuple(settings), ProviderCoverage(str(monitor_id), str(status), str(detail), tuple(sources)))


@dataclass(frozen=True)
class PostureCollectionResult:
    snapshot: PostureSnapshot
    changes: tuple[PostureChange, ...] = ()
    audit_entries: tuple[PostureAuditEntry, ...] = ()
    collection_warnings: tuple[str, ...] = ()
    complete: bool = True
    cancelled: bool = False


def _enum_value(enum_type, value: Any, default):
    if isinstance(value, enum_type):
        return value
    text = str(value or "").strip().casefold()
    for member in enum_type:
        if text in {member.value.casefold(), member.name.casefold()}:
            return member
    return default
