from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .models import ChangeDirection, ChangeType, PostureSeverity, SettingState
from .mitigations import assess_mitigation_change, summarize_mitigations


@dataclass(frozen=True)
class SeverityDecision:
    severity: PostureSeverity
    direction: ChangeDirection
    explanation: str
    recommended_action: str


_HIGH_CONTROLS = {
    "defender.real_time_protection",
    "defender.cloud_protection",
    "defender.behavior_monitoring",
    "defender.tamper_protection",
    "device.memory_integrity",
    "device.virtualization_based_security",
    "device.lsa_protection",
    "device.vulnerable_driver_blocklist",
    "system.exploit_protection",
    "system.smartscreen",
}


def classify_change(
    setting_id: str,
    old_state: SettingState,
    new_state: SettingState,
    change_type: ChangeType,
    old_value: Any = None,
    new_value: Any = None,
) -> SeverityDecision:
    key = setting_id.casefold()
    coverage_states = {SettingState.UNKNOWN, SettingState.UNAVAILABLE, SettingState.NOT_APPLICABLE}
    if new_state in coverage_states or (
        old_state in coverage_states and new_state not in coverage_states
    ):
        return SeverityDecision(
            PostureSeverity.INFORMATIONAL,
            ChangeDirection.COVERAGE,
            "Collection coverage changed; the protection state was not inferred from missing data.",
            "Review provider availability and collect another snapshot before drawing a security conclusion.",
        )

    if key == "device.virtualization_based_security":
        old_running = _vbs_running(old_state, old_value)
        new_running = _vbs_running(new_state, new_value)
        if new_running is None or (old_running is None and new_running is not None):
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.COVERAGE,
                "VBS runtime coverage changed; configured intent was not treated as proof that VBS is running.",
                "Collect another snapshot and review Device Guard runtime status before drawing a security conclusion.",
            )
        if old_running is True and new_running is False:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "Virtualization Based Security is no longer running, reducing isolation-backed Windows protections.",
                "Validate the runtime change and restore the approved VBS policy through normal administration if unauthorized.",
            )
        if old_running is False and new_running is True:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.IMPROVEMENT,
                "Virtualization Based Security began running.",
                "Confirm the improved runtime state remains stable in a later snapshot.",
            )

    if key.startswith("defender.exclusions."):
        if change_type is ChangeType.SET_MEMBER_ADDED:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "A Microsoft Defender exclusion was added, reducing inspection for the excluded item.",
                "Confirm the exclusion is authorized and narrowly scoped; remove it manually through approved administration if it is not expected.",
            )
        if change_type is ChangeType.SET_MEMBER_REMOVED:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.IMPROVEMENT,
                "A Microsoft Defender exclusion was removed, restoring inspection coverage for the item.",
                "Confirm the removal matches the intended security policy.",
            )

    if key == "system.fast_startup":
        return SeverityDecision(
            PostureSeverity.INFORMATIONAL,
            ChangeDirection.NEUTRAL,
            "Fast Startup changed. This affects boot behavior but is not treated as a direct protection loss.",
            "Review the change against endpoint power and forensic-readiness policy.",
        )

    if key == "system.exploit_protection":
        old_summary = summarize_mitigations(old_value)
        new_summary = summarize_mitigations(new_value)
        if not old_summary.known or not new_summary.known:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.COVERAGE,
                "Exploit Protection configuration visibility changed; protection strength was not inferred from opaque data.",
                "Review the raw system mitigation configuration and collect another snapshot.",
            )
        weakened, improved = assess_mitigation_change(old_value, new_value)
        if weakened and not improved:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "One or more unambiguous Windows Exploit Protection mitigations changed from ON to OFF.",
                "Validate the changed mitigation fields against the approved Exploit Protection policy.",
            )
        if improved and not weakened:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.IMPROVEMENT,
                "One or more unambiguous Windows Exploit Protection mitigations changed from OFF to ON.",
                "Confirm the improved mitigation policy remains stable in a later snapshot.",
            )
        return SeverityDecision(
            PostureSeverity.MEDIUM,
            ChangeDirection.NEUTRAL,
            "The Windows Exploit Protection configuration changed. Individual mitigation fields can have inverse semantics, so IronShield does not infer stronger or weaker protection from the raw enum direction alone.",
            "Compare the changed fields with the approved Exploit Protection policy and review any unexpected drift.",
        )

    if key == "device.lsa_protection" and isinstance(old_value, dict) and isinstance(new_value, dict):
        old_configured = old_value.get("configured")
        new_configured = new_value.get("configured")
        if old_configured is True and new_configured is False:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "The registry configuration requesting LSA protected-process startup was disabled.",
                "Validate the policy change and use approved Windows administration to restore it if unauthorized.",
            )
        if old_configured is False and new_configured is True:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.IMPROVEMENT,
                "LSA protected-process startup was configured; runtime activation remains unverified.",
                "Confirm protected LSASS startup after the next full restart using approved Windows verification guidance.",
            )

    if key == "device.memory_integrity" and isinstance(old_value, dict) and isinstance(new_value, dict):
        old_running = old_value.get("running")
        new_running = new_value.get("running")
        old_configured = old_value.get("configured")
        new_configured = new_value.get("configured")
        if old_configured is True and new_configured is False:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "Memory Integrity configuration was disabled, reducing kernel code-integrity protection.",
                "Validate the change and restore the approved policy through authorized Windows administration if unexpected.",
            )
        if new_running is None or (old_running is None and new_running is not None):
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.COVERAGE,
                "Memory Integrity runtime coverage changed; registry configuration was not treated as runtime proof.",
                "Collect another snapshot and review Device Guard runtime status before drawing a security conclusion.",
            )
        if old_running is True and new_running is False:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "Memory Integrity is no longer running or configured, reducing kernel code-integrity protection.",
                "Validate the change and restore the approved policy through authorized Windows administration if unexpected.",
            )
        if old_running is False and new_running is True:
            return SeverityDecision(
                PostureSeverity.INFORMATIONAL,
                ChangeDirection.IMPROVEMENT,
                "Memory Integrity began running.",
                "Confirm the improved runtime state remains stable in a later snapshot.",
            )
    disabled = _became_disabled(old_state, new_state, old_value, new_value)
    enabled = _became_enabled(old_state, new_state, old_value, new_value)
    if enabled:
        return SeverityDecision(
            PostureSeverity.INFORMATIONAL,
            ChangeDirection.IMPROVEMENT,
            "A Windows security protection was enabled or restored.",
            "Confirm the improved state is expected and remains stable in a later snapshot.",
        )
    if disabled:
        if key == "device.secure_boot":
            return SeverityDecision(
                PostureSeverity.CRITICAL,
                ChangeDirection.DEGRADATION,
                "Secure Boot was disabled, weakening pre-boot trust and boot-chain validation.",
                "Escalate for authorized firmware and policy review; IronShield will not change firmware settings.",
            )
        if key.startswith("firewall.") or key in _HIGH_CONTROLS:
            return SeverityDecision(
                PostureSeverity.HIGH,
                ChangeDirection.DEGRADATION,
                "A significant Windows security protection was disabled or weakened.",
                "Validate the change with the endpoint owner and restore the approved policy through normal administration if unauthorized.",
            )

    if change_type is ChangeType.REMOVED:
        return SeverityDecision(
            PostureSeverity.LOW,
            ChangeDirection.COVERAGE,
            "A previously observed setting is no longer present in the collected configuration.",
            "Review provider coverage and Windows version applicability.",
        )
    return SeverityDecision(
        PostureSeverity.MEDIUM,
        ChangeDirection.NEUTRAL,
        "The Windows security configuration changed and should be reviewed in context.",
        "Confirm the new value matches approved endpoint policy.",
    )


def _became_disabled(old_state: SettingState, new_state: SettingState, old_value: Any, new_value: Any) -> bool:
    return (
        old_state is SettingState.ENABLED and new_state in {SettingState.DISABLED, SettingState.NOT_CONFIGURED}
    ) or (_as_bool(old_value) is True and _as_bool(new_value) is False)


def _became_enabled(old_state: SettingState, new_state: SettingState, old_value: Any, new_value: Any) -> bool:
    return (
        old_state in {SettingState.DISABLED, SettingState.NOT_CONFIGURED} and new_state is SettingState.ENABLED
    ) or (_as_bool(old_value) is False and _as_bool(new_value) is True)


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in {0, 1}:
        return bool(value)
    text = str(value or "").strip().casefold()
    if text in {"true", "enabled", "on", "1", "active", "running"}:
        return True
    if text in {"false", "disabled", "off", "0", "inactive", "not configured"}:
        return False
    return None


def _vbs_running(state: SettingState, value: Any) -> bool | None:
    if isinstance(value, Mapping):
        running = value.get("running")
        return running if isinstance(running, bool) else None
    # Legacy snapshots stored one boolean for both CIM status 1 (configured but
    # not running) and status 2 (running), and could also be registry-derived.
    # Preserve compatibility without treating that ambiguous value as runtime
    # proof. Structured current snapshots are the authoritative runtime source.
    return None
