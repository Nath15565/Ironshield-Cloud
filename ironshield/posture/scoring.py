from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .models import PostureScoreDeduction, PostureSetting, SettingState


CONTROL_WEIGHTS: dict[str, float] = {
    "defender.real_time_protection": 15,
    "defender.cloud_protection": 8,
    "defender.behavior_monitoring": 8,
    "defender.tamper_protection": 10,
    "device.memory_integrity": 12,
    "device.lsa_protection": 10,
    "device.virtualization_based_security": 8,
    "device.secure_boot": 15,
    "device.vulnerable_driver_blocklist": 8,
    "firewall.domain": 5,
    "firewall.private": 5,
    "firewall.public": 5,
    "system.smartscreen": 5,
    "security_center.antivirus_providers": 5,
}


@dataclass(frozen=True)
class PostureScoreResult:
    score: int
    coverage_percent: float
    known_weight: float
    applicable_weight: float
    deductions: tuple[PostureScoreDeduction, ...]


def calculate_posture_score(settings: Iterable[PostureSetting]) -> PostureScoreResult:
    by_id = {item.setting_id.casefold(): item for item in settings}
    applicable_weight = 0.0
    known_weight = 0.0
    healthy_weight = 0.0
    deductions: list[PostureScoreDeduction] = []
    for setting_id, weight in CONTROL_WEIGHTS.items():
        setting = by_id.get(setting_id)
        if setting is not None and (not setting.applicable or setting.state is SettingState.NOT_APPLICABLE):
            continue
        applicable_weight += weight
        if setting is None:
            continue
        known, health_fraction = _control_health(setting)
        if not known:
            continue
        known_weight += weight
        healthy_weight += weight * health_fraction
        deduction = weight * (1.0 - health_fraction)
        if deduction > 0:
            deductions.append(PostureScoreDeduction(setting.setting_id, deduction, f"{setting.name} is not in the expected protected state."))
    score = round((healthy_weight / known_weight) * 100) if known_weight else 0
    coverage = (known_weight / applicable_weight) * 100 if applicable_weight else 0.0
    return PostureScoreResult(
        score=max(0, min(100, score)),
        coverage_percent=round(coverage, 2),
        known_weight=known_weight,
        applicable_weight=applicable_weight,
        deductions=tuple(sorted(deductions, key=lambda item: item.setting_id)),
    )


def _control_health(setting: PostureSetting) -> tuple[bool, float]:
    if not setting.state.known:
        return False, 0.0
    if setting.setting_id.casefold() == "device.virtualization_based_security":
        value = setting.value
        if isinstance(value, dict):
            running = value.get("running")
            if isinstance(running, bool):
                return True, 1.0 if running else 0.0
        # Registry-only evidence and legacy booleans can show configured intent,
        # but cannot establish the runtime state required for a healthy VBS
        # score. Older collectors collapsed CIM statuses 1 and 2 to True.
        if value is False:
            return True, 0.0
        return False, 0.0
    if setting.setting_id.casefold() in {"device.memory_integrity", "device.lsa_protection"}:
        value = setting.value
        if isinstance(value, dict):
            running = value.get("running")
            configured = value.get("configured")
            if running is True:
                return True, 1.0
            if configured is False:
                return True, 0.0
            return False, 0.0
        if value is False:
            return True, 0.0
        return False, 0.0
    return True, 1.0 if _healthy(setting) else 0.0


def _healthy(setting: PostureSetting) -> bool:
    if setting.state is SettingState.ENABLED:
        return True
    if setting.state in {SettingState.DISABLED, SettingState.NOT_CONFIGURED}:
        return False
    value = setting.value
    if setting.setting_id.casefold() == "security_center.antivirus_providers":
        return isinstance(value, list) and bool(value)
    if setting.state is SettingState.CONFIGURED:
        if isinstance(value, bool):
            return value
        if isinstance(value, dict):
            return bool(value)
        return value not in (None, "", [], {})
    return False
