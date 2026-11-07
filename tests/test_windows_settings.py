from __future__ import annotations

import unittest

from ironshield.health.settings import (
    WINDOWS_SETTINGS_ACTIONS,
    open_windows_settings,
)


class WindowsSettingsAllowlistTests(unittest.TestCase):
    def test_allowlist_contains_only_fixed_windows_settings_uris(self) -> None:
        self.assertEqual(
            set(WINDOWS_SETTINGS_ACTIONS),
            {
                "windows_security",
                "windows_update",
                "windows_update_restart",
                "device_encryption",
                "network_status",
            },
        )
        self.assertTrue(
            all(
                action.uri.startswith("ms-settings:")
                and "{" not in action.uri
                and "}" not in action.uri
                for action in WINDOWS_SETTINGS_ACTIONS.values()
            )
        )

    def test_explicit_action_opens_exact_allowlisted_uri(self) -> None:
        opened: list[str] = []
        result = open_windows_settings(
            "windows_update",
            opener=opened.append,
            platform="nt",
        )
        self.assertTrue(result.opened)
        self.assertEqual(opened, ["ms-settings:windowsupdate"])
        self.assertIn("does not", result.instruction)

    def test_unknown_action_cannot_inject_a_uri(self) -> None:
        with self.assertRaises(ValueError):
            open_windows_settings(
                "ms-settings:privacy;danger",
                opener=lambda _uri: None,
                platform="nt",
            )

    def test_unavailable_launcher_returns_instructional_fallback(self) -> None:
        result = open_windows_settings(
            "device_encryption",
            platform="posix",
        )
        self.assertFalse(result.opened)
        self.assertIn("Device encryption", result.instruction)


if __name__ == "__main__":
    unittest.main()
