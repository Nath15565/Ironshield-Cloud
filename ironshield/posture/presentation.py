from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from enum import Enum
from typing import Any, Iterable, Mapping


class PostureTimeRange(str, Enum):
    ALL = "all"
    TODAY = "today"
    LAST_24_HOURS = "last_24_hours"
    LAST_WEEK = "last_week"


@dataclass(frozen=True)
class PostureChangeFilter:
    time_range: PostureTimeRange | str = PostureTimeRange.ALL
    critical_only: bool = False
    component: str | None = None
    direction: str | None = None


@dataclass(frozen=True)
class PostureChangeRow:
    identifier: str
    timestamp: str
    component: str
    setting: str
    severity: str
    direction: str
    old_value: str
    new_value: str
    explanation: str


def filter_changes(
    changes: Iterable[object],
    filters: PostureChangeFilter | None = None,
    *,
    now: datetime | None = None,
    local_timezone: tzinfo | None = None,
) -> list[object]:
    """Apply composable posture filters and return newest records first.

    ``Today`` is a local-calendar boundary. The other requested ranges are
    rolling UTC durations, making ``Today`` and ``Last 24 Hours`` meaningfully
    distinct near midnight.
    """

    selected = filters or PostureChangeFilter()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current_utc = current.astimezone(timezone.utc)
    local_zone = local_timezone or current.astimezone().tzinfo or timezone.utc
    period = _time_range(selected.time_range)
    start_utc: datetime | None = None
    if period is PostureTimeRange.TODAY:
        local_now = current.astimezone(local_zone)
        start_utc = local_now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    elif period is PostureTimeRange.LAST_24_HOURS:
        start_utc = current_utc - timedelta(hours=24)
    elif period is PostureTimeRange.LAST_WEEK:
        start_utc = current_utc - timedelta(days=7)

    component_filter = str(selected.component or "").strip().casefold()
    direction_filter = _direction_key(selected.direction)
    accepted: list[tuple[datetime | None, int, object]] = []
    for index, change in enumerate(changes):
        timestamp = _change_timestamp(change)
        if start_utc is not None and (timestamp is None or timestamp < start_utc or timestamp > current_utc):
            continue
        severity = _enum_text(_value(change, "severity", default="Informational"))
        if selected.critical_only and severity.casefold() != "critical":
            continue
        component = _component(change)
        if component_filter and component.casefold() != component_filter:
            continue
        direction = _enum_text(_value(change, "direction", "change_direction", default=""))
        if direction_filter and _direction_key(direction) != direction_filter:
            continue
        accepted.append((timestamp, index, change))
    accepted.sort(
        key=lambda item: (item[0] is not None, item[0] or datetime.min.replace(tzinfo=timezone.utc), -item[1]),
        reverse=True,
    )
    return [item[2] for item in accepted]


def change_row(change: object) -> PostureChangeRow:
    setting = _setting_name(change)
    return PostureChangeRow(
        identifier=_identifier(change),
        timestamp=_timestamp_text(change),
        component=_component(change),
        setting=setting,
        severity=_enum_text(_value(change, "severity", default="Informational")),
        direction=_enum_text(_value(change, "direction", "change_direction", default="Changed")),
        old_value=format_posture_value(_value(change, "old_value", "previous_value")),
        new_value=format_posture_value(_value(change, "new_value", "current_value")),
        explanation=str(_value(change, "explanation", "reason", default="")),
    )


def format_change_detail(change: object, audit_entry: object | None = None) -> str:
    """Render an inert, forensic-oriented plain-text change detail."""

    row = change_row(change)
    source = str(_value(change, "detection_source", "source", "provider", default="Not available"))
    recommended_action = str(
        _value(change, "recommended_action", "recommendation", "guidance", default="Review the change with local administrative context.")
    )
    audit_id = _identifier(audit_entry) if audit_entry is not None else row.identifier
    before_id = str(
        _value(
            audit_entry or change,
            "previous_snapshot_id",
            "snapshot_before_id",
            "old_snapshot_id",
            "before_snapshot_id",
            default=_value(change, "snapshot_before_id", "previous_snapshot_id", "old_snapshot_id", default=""),
        )
        or "Not available"
    )
    after_id = str(
        _value(
            audit_entry or change,
            "snapshot_id",
            "snapshot_after_id",
            "new_snapshot_id",
            "after_snapshot_id",
            default=_value(change, "snapshot_after_id", "snapshot_id", "new_snapshot_id", default=""),
        )
        or "Not available"
    )
    lines = [
        "Security Posture Change",
        "",
        f"Audit ID: {audit_id or 'Not available'}",
        f"Timestamp (UTC): {row.timestamp or 'Not available'}",
        f"Component: {row.component or 'Not available'}",
        f"Setting: {row.setting or 'Not available'}",
        f"Severity: {row.severity}",
        f"Direction: {row.direction}",
        f"Detection source: {source}",
        "",
        "Old value",
        row.old_value,
        f"State: {_enum_text(_value(change, 'old_state', default='Unknown'))}",
        "",
        "New value",
        row.new_value,
        f"State: {_enum_text(_value(change, 'new_state', default='Unknown'))}",
        "",
        "Why this matters",
        row.explanation or "No explanation was recorded.",
        "",
        "Recommended action",
        recommended_action,
        "",
        f"Previous snapshot: {before_id}",
        f"Current snapshot: {after_id}",
    ]
    warnings = _value(change, "warnings", "collection_warnings", default=[])
    if warnings:
        if isinstance(warnings, (str, bytes)):
            warning_values = [str(warnings)]
        else:
            try:
                warning_values = [str(value) for value in warnings]
            except TypeError:
                warning_values = [str(warnings)]
        lines.extend(["", "Collection warnings"])
        lines.extend(f"- {warning}" for warning in warning_values if warning)
    return "\n".join(lines)


def format_posture_value(value: object) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, default=str)
        except (TypeError, ValueError):
            return str(value)
    text = str(value)
    return text if text else "Empty"


def posture_tone(value: object) -> str:
    """Map a status/severity/direction to an existing UI-friendly tone."""

    text = _enum_text(value).strip().casefold().replace("-", "_").replace(" ", "_")
    if text in {"critical"}:
        return "critical"
    if text in {"high", "warning", "degradation", "degraded", "disabled"}:
        return "warning"
    if text in {"healthy", "enabled", "improvement", "positive_improvement", "clean"}:
        return "healthy"
    if text in {"changed", "modified", "added", "removed"}:
        return "changed"
    return "unknown"


# Short aliases for UI/controller callers.
ChangeFilter = PostureChangeFilter
TimeRange = PostureTimeRange


def _value(value: object, *names: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        for name in names:
            if name in value:
                return value[name]
        return default
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return default


def _identifier(value: object | None) -> str:
    if value is None:
        return ""
    return str(_value(value, "audit_id", "change_id", "entry_id", "id", default="") or "")


def _setting_name(change: object) -> str:
    value = _value(change, "name", "setting_name", "setting_id", "key", "path", default="")
    if value:
        return str(value)
    setting = _value(change, "setting", default=None)
    return str(_value(setting, "display_name", "name", "key", "id", default="") or "")


def _component(change: object) -> str:
    value = _value(change, "component", "category", default="")
    if value:
        return _enum_text(value)
    setting = _value(change, "setting", default=None)
    value = _value(setting, "component", "category", default="")
    if value:
        return _enum_text(value)
    setting_name = _setting_name(change)
    return setting_name.split(".", 1)[0].replace("_", " ").title() if setting_name else ""


def _timestamp_text(change: object) -> str:
    value = _value(change, "detected_at", "timestamp", "observed_at", "changed_at", default="")
    if isinstance(value, datetime):
        parsed = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return str(value or "")


def _change_timestamp(change: object) -> datetime | None:
    text = _timestamp_text(change).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _enum_text(value: object) -> str:
    if isinstance(value, Enum):
        value = value.value
    return str(value or "")


def _direction_key(value: object) -> str:
    text = _enum_text(value).strip().casefold().replace("-", " ").replace("_", " ")
    if text in {"positive improvement", "improved"}:
        return "improvement"
    if text in {"degraded", "decrease"}:
        return "degradation"
    return "_".join(text.split())


def _time_range(value: PostureTimeRange | str) -> PostureTimeRange:
    if isinstance(value, PostureTimeRange):
        return value
    normalized = str(value).strip().casefold().replace(" ", "_").replace("-", "_")
    aliases = {
        "24_hours": PostureTimeRange.LAST_24_HOURS,
        "last_24h": PostureTimeRange.LAST_24_HOURS,
        "week": PostureTimeRange.LAST_WEEK,
        "last_7_days": PostureTimeRange.LAST_WEEK,
    }
    if normalized in aliases:
        return aliases[normalized]
    try:
        return PostureTimeRange(normalized)
    except ValueError:
        return PostureTimeRange.ALL
