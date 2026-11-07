from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


_ENABLED = {"on", "enabled", "1"}
_DISABLED = {"off", "disabled", "2"}
_UNCONFIGURED = {"notset", "not set", "not configured", "default", "inherit", "0"}
_IGNORED_KEYS = {"processname", "source", "id", "eafmodules"}


@dataclass(frozen=True)
class MitigationSummary:
    enabled: int = 0
    disabled: int = 0
    unconfigured: int = 0
    unknown: int = 0

    @property
    def known(self) -> bool:
        return (self.enabled + self.disabled) > 0

    @property
    def health_fraction(self) -> float:
        total = self.enabled + self.disabled
        return (self.enabled / total) if total else 0.0

    def to_dict(self) -> dict[str, int | float]:
        return {
            "enabled": self.enabled,
            "disabled": self.disabled,
            "unconfigured": self.unconfigured,
            "unknown": self.unknown,
        }


def summarize_mitigations(value: Any) -> MitigationSummary:
    counts = [0, 0, 0, 0]

    def visit(item: Any, key: str = "") -> None:
        normalized_key = key.strip().casefold()
        if (
            normalized_key in _IGNORED_KEYS
            or normalized_key.startswith("override")
            or normalized_key.startswith("audit")
        ):
            return
        if isinstance(item, Mapping):
            for nested_key, nested in item.items():
                visit(nested, str(nested_key))
            return
        if isinstance(item, (list, tuple)):
            for nested in item:
                visit(nested, key)
            return
        # Get-ProcessMitigation uses enum values 0=NOTSET, 1=ON, 2=OFF.
        # Boolean leaves are module metadata (principally Override*) rather
        # than mitigation state and are not interpreted as protection state.
        if isinstance(item, bool):
            counts[3] += 1
            return
        if item is None:
            counts[2] += 1
            return
        text = str(item).strip().casefold()
        if text in _ENABLED:
            counts[0] += 1
        elif text in _DISABLED:
            counts[1] += 1
        elif text in _UNCONFIGURED or not text:
            counts[2] += 1
        else:
            counts[3] += 1

    visit(value)
    return MitigationSummary(*counts)


def assess_mitigation_change(old_value: Any, new_value: Any) -> tuple[int, int]:
    """Count unambiguous protection-positive fields weakened and improved.

    Windows exposes inverse fields such as ``AllowStoreSignedBinaries`` and
    telemetry-only switches beside protection controls. Those fields remain
    neutral. Only an allowlisted family where ON unambiguously enables a
    mitigation is directionally classified.
    """

    old_states = _mitigation_state_map(old_value)
    new_states = _mitigation_state_map(new_value)
    weakened = 0
    improved = 0
    for path in set(old_states) & set(new_states):
        leaf = path.rsplit(".", 1)[-1]
        if not _protection_positive_leaf(leaf):
            continue
        old_state = old_states[path]
        new_state = new_states[path]
        if old_state == "on" and new_state == "off":
            weakened += 1
        elif old_state == "off" and new_state == "on":
            improved += 1
    return weakened, improved


def _mitigation_state_map(value: Any) -> dict[str, str]:
    states: dict[str, str] = {}

    def visit(item: Any, key: str = "", prefix: str = "") -> None:
        normalized_key = key.strip().casefold()
        if (
            normalized_key in _IGNORED_KEYS
            or normalized_key.startswith("override")
            or normalized_key.startswith("audit")
        ):
            return
        path = f"{prefix}.{normalized_key}".strip(".")
        if isinstance(item, Mapping):
            for nested_key, nested in item.items():
                visit(nested, str(nested_key), path)
            return
        if isinstance(item, bool) or isinstance(item, (list, tuple)) or item is None:
            return
        text = str(item).strip().casefold()
        if text in _ENABLED:
            states[path] = "on"
        elif text in _DISABLED:
            states[path] = "off"
        elif text in _UNCONFIGURED:
            states[path] = "notset"

    visit(value)
    return states


def _protection_positive_leaf(leaf: str) -> bool:
    normalized = leaf.casefold()
    if normalized.startswith(("allow", "audit", "override", "telemetry", "emulate")):
        return False
    return normalized == "enable" or normalized.startswith(
        (
            "enable",
            "block",
            "disable",
            "enforce",
            "disallow",
            "forcerelocate",
            "requireinfo",
            "bottomup",
            "highentropy",
            "strict",
            "suppress",
            "microsoftsignedonly",
            "prefersystem32",
            "usershadowstack",
            "setcontextipvalidation",
            "terminateonerror",
        )
    )
