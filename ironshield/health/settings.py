from __future__ import annotations

import os
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Mapping


@dataclass(frozen=True)
class WindowsSettingsAction:
    action_id: str
    label: str
    uri: str
    opens: str
    fallback_instruction: str


@dataclass(frozen=True)
class SettingsLaunchResult:
    action_id: str
    opened: bool
    uri: str
    instruction: str
    error: str = ""


_ACTIONS = {
    "windows_security": WindowsSettingsAction(
        "windows_security",
        "Open Windows Security",
        "ms-settings:windowsdefender",
        "Opens the Windows Security page. IronShield does not change a protection setting.",
        "Open Start, search for Windows Security, and select the protection area named in the recommendation.",
    ),
    "windows_update": WindowsSettingsAction(
        "windows_update",
        "Open Windows Update",
        "ms-settings:windowsupdate",
        "Opens Windows Update. IronShield does not download or install updates.",
        "Open Settings > Windows Update and review the available update status.",
    ),
    "windows_update_restart": WindowsSettingsAction(
        "windows_update_restart",
        "Open restart options",
        "ms-settings:windowsupdate-restartoptions",
        "Opens Windows Update restart options. IronShield does not restart the device.",
        "Open Settings > Windows Update > Restart options and choose a safe time if a restart is pending.",
    ),
    "device_encryption": WindowsSettingsAction(
        "device_encryption",
        "Open Device encryption",
        "ms-settings:deviceencryption",
        "Opens Device encryption when that page is available. IronShield does not enable encryption.",
        "Open Settings and search for Device encryption or Manage BitLocker. Review recovery-key readiness before making a change.",
    ),
    "network_status": WindowsSettingsAction(
        "network_status",
        "Open Network settings",
        "ms-settings:network-status",
        "Opens Network & internet settings. IronShield does not change a network profile.",
        "Open Settings > Network & internet and review the active network profile.",
    ),
}

WINDOWS_SETTINGS_ACTIONS: Mapping[str, WindowsSettingsAction] = MappingProxyType(
    _ACTIONS
)


def open_windows_settings(
    action_id: str,
    *,
    opener: Callable[[str], object] | None = None,
    platform: str | None = None,
) -> SettingsLaunchResult:
    """Open one fixed Windows URI after an explicit caller/user action."""

    if action_id not in WINDOWS_SETTINGS_ACTIONS:
        raise ValueError(f"Windows settings action is not allowlisted: {action_id}")
    action = WINDOWS_SETTINGS_ACTIONS[action_id]
    platform_name = platform or os.name
    if platform_name != "nt":
        return SettingsLaunchResult(
            action_id,
            False,
            action.uri,
            action.fallback_instruction,
            "Windows settings links are available only on Windows.",
        )
    selected_opener = opener
    if selected_opener is None:
        selected_opener = getattr(os, "startfile", None)
    if selected_opener is None:
        return SettingsLaunchResult(
            action_id,
            False,
            action.uri,
            action.fallback_instruction,
            "The Windows URI launcher is unavailable.",
        )
    try:
        selected_opener(action.uri)
    except OSError as exc:
        return SettingsLaunchResult(
            action_id,
            False,
            action.uri,
            action.fallback_instruction,
            str(exc),
        )
    return SettingsLaunchResult(
        action_id,
        True,
        action.uri,
        action.opens,
    )
