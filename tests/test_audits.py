from __future__ import annotations

import sys
import unittest
from unittest import mock

from ironshield.audits import StartupAuditor


class StartupAuditorTests(unittest.TestCase):
    def test_registry_run_items_includes_every_value_from_key(self) -> None:
        fake_winreg = _FakeWinreg(
            {
                ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"): [
                    ("First", r"C:\Tools\first.exe"),
                    ("Second", r"C:\Tools\second.exe"),
                ]
            }
        )

        with mock.patch.dict(sys.modules, {"winreg": fake_winreg}), mock.patch("ironshield.audits.os.name", "nt"):
            items = StartupAuditor()._registry_run_items()

        self.assertEqual([item.name for item in items], ["First", "Second"])
        self.assertEqual([item.command for item in items], [r"C:\Tools\first.exe", r"C:\Tools\second.exe"])
        self.assertTrue(all(item.location == "HKCU Run" for item in items))


class _FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"

    def __init__(self, values_by_key: dict[tuple[str, str], list[tuple[str, str]]]) -> None:
        self.values_by_key = values_by_key

    def OpenKey(self, root: str, subkey: str) -> "_FakeKey":
        values = self.values_by_key.get((root, subkey))
        if values is None:
            raise OSError(subkey)
        return _FakeKey(values)

    def QueryInfoKey(self, key: "_FakeKey") -> tuple[int, int, int]:
        return (0, len(key.values), 0)

    def EnumValue(self, key: "_FakeKey", index: int) -> tuple[str, str, int]:
        name, value = key.values[index]
        return (name, value, 1)


class _FakeKey:
    def __init__(self, values: list[tuple[str, str]]) -> None:
        self.values = values

    def __enter__(self) -> "_FakeKey":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        return None


if __name__ == "__main__":
    unittest.main()
