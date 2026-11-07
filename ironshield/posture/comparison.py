from __future__ import annotations

from dataclasses import replace
from typing import Any, Iterable, Mapping

from .canonical import canonical_hash, canonical_json
from .models import ChangeType, PostureChange, PostureSetting, PostureSnapshot, SettingState
from .severity import classify_change


_EXCLUSION_KEYS = {
    "defender.exclusions.paths",
    "defender.exclusions.extensions",
    "defender.exclusions.processes",
}


def compare_snapshots(older: PostureSnapshot | Mapping[str, Any], newer: PostureSnapshot | Mapping[str, Any]) -> list[PostureChange]:
    before = older if isinstance(older, PostureSnapshot) else PostureSnapshot.from_dict(older)
    after = newer if isinstance(newer, PostureSnapshot) else PostureSnapshot.from_dict(newer)
    old_map = before.setting_map
    new_map = after.setting_map
    changes: list[PostureChange] = []
    for setting_id in sorted(set(old_map) | set(new_map), key=str.casefold):
        old = old_map.get(setting_id)
        new = new_map.get(setting_id)
        if old is not None and new is not None and setting_id.casefold() in _EXCLUSION_KEYS:
            changes.extend(_compare_set_members(before, after, old, new))
            continue
        if old is not None and new is not None and old.state == new.state:
            if old.value_hash == new.value_hash or _legacy_vbs_value_equivalent(setting_id, old.value, new.value):
                continue
        if old is None and new is not None:
            changes.append(_change(before, after, None, new, ChangeType.ADDED, None, new.value))
        elif new is None and old is not None:
            changes.append(_change(before, after, old, None, ChangeType.REMOVED, old.value, None))
        elif old is not None and new is not None:
            change_type = (
                ChangeType.UNKNOWN
                if new.state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}
                or old.state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}
                else ChangeType.MODIFIED
            )
            changes.append(_change(before, after, old, new, change_type, old.value, new.value))
    return _correlate(changes, after.machine.boot_id)


def compare_with_last_known(
    history: Iterable[PostureSnapshot | Mapping[str, Any]],
    newer: PostureSnapshot | Mapping[str, Any],
) -> list[PostureChange]:
    """Compare with the latest snapshot without letting coverage gaps mask drift.

    Coverage transitions are normally compared to the immediate predecessor.
    If that predecessor lacks a known value which was observed earlier, a real
    change is instead classified against the most recent known value. The
    resulting record keeps the actual historical snapshot as its before ID.
    """

    prior = tuple(
        value if isinstance(value, PostureSnapshot) else PostureSnapshot.from_dict(value)
        for value in history
    )
    after = newer if isinstance(newer, PostureSnapshot) else PostureSnapshot.from_dict(newer)
    if not prior:
        return []
    immediate = prior[-1]
    raw = compare_snapshots(immediate, after)
    by_setting: dict[str, list[PostureChange]] = {}
    for change in raw:
        by_setting.setdefault(change.setting_id, []).append(change)

    final: list[PostureChange] = []
    for setting_id in sorted(by_setting, key=str.casefold):
        selected = by_setting[setting_id]
        old = immediate.setting_map.get(setting_id)
        new = after.setting_map.get(setting_id)
        old_unknown = old is None or not _has_known_security_value(old)
        if old_unknown and new is not None and _has_known_security_value(new):
            baseline = _last_known_snapshot(prior[:-1], setting_id)
            if baseline is not None:
                baseline_setting = baseline.setting_map[setting_id]
                candidate = _compare_one_setting(baseline, after, baseline_setting, new)
                if candidate:
                    selected = candidate
        final.extend(
            replace(change, correlation_id="", related_change_ids=())
            for change in selected
        )
    return _correlate(final, after.machine.boot_id)


def settings_requiring_last_known(
    previous: PostureSnapshot,
    newer: PostureSnapshot,
) -> set[str]:
    """Return current known settings whose immediate predecessor is a gap."""

    required: set[str] = set()
    old_map = previous.setting_map
    for setting_id, new in newer.setting_map.items():
        old = old_map.get(setting_id)
        if _has_known_security_value(new) and (old is None or not _has_known_security_value(old)):
            required.add(setting_id)
    return required


def snapshot_known_settings(snapshot: PostureSnapshot, setting_ids: Iterable[str]) -> set[str]:
    """Identify requested setting IDs with usable last-known security values."""

    values = snapshot.setting_map
    return {
        setting_id
        for setting_id in setting_ids
        if setting_id in values and _has_known_security_value(values[setting_id])
    }


def _last_known_snapshot(history: Iterable[PostureSnapshot], setting_id: str) -> PostureSnapshot | None:
    for snapshot in reversed(tuple(history)):
        setting = snapshot.setting_map.get(setting_id)
        if setting is not None and _has_known_security_value(setting):
            return snapshot
    return None


def _has_known_security_value(setting: PostureSetting) -> bool:
    if setting.state in {
        SettingState.UNKNOWN,
        SettingState.UNAVAILABLE,
        SettingState.NOT_APPLICABLE,
    }:
        return False
    if setting.setting_id.casefold() == "device.virtualization_based_security":
        value = setting.value
        if isinstance(value, Mapping):
            return isinstance(value.get("running"), bool)
        # The legacy boolean schema collapsed configured and running states, so
        # it is not safe to use as a last-known runtime baseline.
        return False
    if setting.setting_id.casefold() in {"device.memory_integrity", "device.lsa_protection"}:
        value = setting.value
        if isinstance(value, Mapping):
            if value.get("configured") is True:
                return value.get("running") is True
            return value.get("configured") is False
        return value is False
    return True


def _compare_one_setting(
    before: PostureSnapshot,
    after: PostureSnapshot,
    old: PostureSetting,
    new: PostureSetting,
) -> list[PostureChange]:
    if old.setting_id.casefold() in _EXCLUSION_KEYS:
        return _compare_set_members(before, after, old, new)
    if old.state == new.state and (
        old.value_hash == new.value_hash
        or _legacy_vbs_value_equivalent(old.setting_id, old.value, new.value)
    ):
        return []
    change_type = (
        ChangeType.UNKNOWN
        if new.state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}
        or old.state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}
        else ChangeType.MODIFIED
    )
    return [_change(before, after, old, new, change_type, old.value, new.value)]


def _compare_set_members(before: PostureSnapshot, after: PostureSnapshot, old: PostureSetting, new: PostureSetting) -> list[PostureChange]:
    if not old.state.known or not new.state.known:
        if old.state == new.state and old.value_hash == new.value_hash:
            return []
        return [_change(before, after, old, new, ChangeType.UNKNOWN, old.value, new.value)]
    old_items = _normalized_members(old.setting_id, old.value)
    new_items = _normalized_members(new.setting_id, new.value)
    changes = [
        _change(before, after, old, new, ChangeType.SET_MEMBER_REMOVED, original, None, discriminator=normalized)
        for normalized, original in sorted(old_items.items())
        if normalized not in new_items
    ]
    changes.extend(
        _change(before, after, old, new, ChangeType.SET_MEMBER_ADDED, None, original, discriminator=normalized)
        for normalized, original in sorted(new_items.items())
        if normalized not in old_items
    )
    return changes


def _normalized_members(setting_id: str, value: Any) -> dict[str, Any]:
    items = value if isinstance(value, (list, tuple, set)) else ([] if value in (None, "") else [value])
    result: dict[str, Any] = {}
    for item in items:
        text = str(item).strip()
        if setting_id.casefold().endswith("extensions"):
            normalized = text.lstrip(".").casefold()
        else:
            normalized = text.replace("/", "\\").rstrip("\\").casefold()
        if normalized:
            result.setdefault(normalized, item)
    return result


def _legacy_vbs_value_equivalent(setting_id: str, old_value: Any, new_value: Any) -> bool:
    """Avoid one-time drift when a legacy boolean VBS snapshot meets v1 runtime detail."""

    if setting_id.casefold() != "device.virtualization_based_security":
        return False
    legacy: bool | None = None
    structured: Mapping[str, Any] | None = None
    if isinstance(old_value, bool) and isinstance(new_value, Mapping):
        legacy, structured = old_value, new_value
    elif isinstance(new_value, bool) and isinstance(old_value, Mapping):
        legacy, structured = new_value, old_value
    if legacy is None or structured is None:
        return False
    runtime_status = structured.get("runtime_status")
    running = structured.get("running")
    # Status 1 (configured but not running) is intentionally not equivalent to
    # a legacy False value: that distinction is the reason runtime detail was
    # added. Registry-confirmed disabled state has no CIM runtime code.
    return isinstance(running, bool) and running is legacy and runtime_status in {None, 0, 2}


def _change(
    before: PostureSnapshot,
    after: PostureSnapshot,
    old: PostureSetting | None,
    new: PostureSetting | None,
    change_type: ChangeType,
    old_value: Any,
    new_value: Any,
    *,
    discriminator: str = "",
) -> PostureChange:
    setting = new or old
    assert setting is not None
    old_state = old.state if old else SettingState.UNKNOWN
    new_state = new.state if new else SettingState.UNKNOWN
    decision = classify_change(setting.setting_id, old_state, new_state, change_type, old_value, new_value)
    identity = {
        "before": before.snapshot_id,
        "after": after.snapshot_id,
        "setting": setting.setting_id,
        "type": change_type.value,
        "old": old_value,
        "new": new_value,
        "member": discriminator,
    }
    return PostureChange(
        change_id=canonical_hash(identity),
        detected_at=after.collected_at,
        snapshot_before_id=before.snapshot_id,
        snapshot_after_id=after.snapshot_id,
        setting_id=setting.setting_id,
        component=setting.component,
        name=setting.name,
        change_type=change_type,
        old_state=old_state,
        new_state=new_state,
        old_value_json=canonical_json(old_value),
        new_value_json=canonical_json(new_value),
        source=setting.source,
        severity=decision.severity,
        direction=decision.direction,
        explanation=decision.explanation,
        recommended_action=decision.recommended_action,
    )


def _correlate(changes: Iterable[PostureChange], boot_id: str) -> list[PostureChange]:
    values = list(changes)
    groups: dict[str, list[PostureChange]] = {}
    for change in values:
        family = change.setting_id.split(".", 1)[0]
        groups.setdefault(family, []).append(change)
    result: list[PostureChange] = []
    for change in values:
        family = change.setting_id.split(".", 1)[0]
        related = groups[family]
        if len(related) < 2:
            result.append(change)
            continue
        correlation_id = canonical_hash({"boot_id": boot_id, "snapshot": change.snapshot_after_id, "family": family})
        result.append(replace(
            change,
            correlation_id=correlation_id,
            related_change_ids=tuple(item.change_id for item in related if item.change_id != change.change_id),
        ))
    return result
