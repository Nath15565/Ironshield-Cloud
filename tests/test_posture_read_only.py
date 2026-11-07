from __future__ import annotations

import re
import threading
import unittest
from unittest.mock import MagicMock, patch

from ironshield.posture.windows_sources import (
    READ_ONLY_POWERSHELL_SCRIPTS,
    READ_ONLY_REGISTRY_QUERIES,
    CommandOutput,
    PowerShellJsonSource,
    RegistryValueSource,
    SourceStatus,
    _CommandTimedOut,
    _execute_command,
    _powershell_environment,
)


class _FakeKey:
    def __init__(self, value, value_type: int = 4) -> None:
        self.value = value
        self.value_type = value_type

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        return None


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = object()
    KEY_READ = 0x20019
    KEY_WRITE = 0x20006
    KEY_WOW64_64KEY = 0x0100

    def __init__(self, value=1, *, error: BaseException | None = None) -> None:
        self.value = value
        self.error = error
        self.open_calls: list[tuple[object, str, int, int]] = []
        self.query_calls: list[str] = []

    def OpenKey(self, root, subkey, reserved, access):
        self.open_calls.append((root, subkey, reserved, access))
        if self.error is not None:
            raise self.error
        return _FakeKey(self.value)

    def QueryValueEx(self, key: _FakeKey, value_name: str):
        self.query_calls.append(value_name)
        return key.value, key.value_type


class PostureReadOnlySourceTests(unittest.TestCase):
    def test_powershell_allowlist_contains_only_fixed_read_operations(self) -> None:
        self.assertEqual(
            set(READ_ONLY_POWERSHELL_SCRIPTS),
            {
                "machine_context",
                "defender_status",
                "defender_preferences",
                "device_guard",
                "secure_boot",
                "firewall_profiles",
                "exploit_protection",
                "antivirus_providers",
                "windows_update",
                "pending_restart",
                "bitlocker_os_volume",
                "defender_activity", "firewall_rules", "scheduled_tasks", "services", "lsa_boot",
            },
        )
        combined = "\n".join(READ_ONLY_POWERSHELL_SCRIPTS.values()).casefold()
        for forbidden in (
            "set-mppreference",
            "add-mppreference",
            "remove-mppreference",
            "set-netfirewallprofile",
            "new-netfirewallrule",
            "remove-netfirewallrule",
            "set-itemproperty",
            "new-itemproperty",
            "remove-itemproperty",
            "reg add",
            "reg delete",
            "enable-windowsoptionalfeature",
            "disable-windowsoptionalfeature",
        ):
            self.assertNotIn(forbidden, combined)
        self.assertNotIn("-executionpolicy", combined)

    def test_powershell_runner_executes_exact_allowlisted_script_without_shell(self) -> None:
        calls: list[tuple[tuple[str, ...], float, object]] = []

        def executor(command, timeout, cancel_event):
            calls.append((command, timeout, cancel_event))
            return CommandOutput(0, '{"RealTimeProtectionEnabled":true}')

        source = PowerShellJsonSource(platform="nt", executor=executor, timeout_seconds=7)
        result = source.query("defender_status")

        self.assertEqual(result.status, SourceStatus.COLLECTED)
        self.assertEqual(result.data["RealTimeProtectionEnabled"], True)
        command = calls[0][0]
        self.assertEqual(command[-1], READ_ONLY_POWERSHELL_SCRIPTS["defender_status"])
        self.assertNotEqual(command[0].casefold(), "powershell")
        self.assertTrue(command[0].casefold().endswith(r"\windowspowershell\v1.0\powershell.exe"))
        self.assertEqual(command[1:5], ("-NoLogo", "-NoProfile", "-NonInteractive", "-Command"))
        self.assertNotIn("cmd", command)
        self.assertNotIn("/c", command)

    def test_default_executor_uses_trusted_working_directory_and_minimal_environment(self) -> None:
        process = MagicMock()
        process.communicate.return_value = ("{}", "")
        process.returncode = 0
        hostile = {
            "PATH": r"C:\attacker",
            "PSModulePath": r"C:\attacker\Modules",
            "COR_ENABLE_PROFILING": "1",
            "COR_PROFILER_PATH": r"C:\attacker\profiler.dll",
        }
        with patch.dict("os.environ", hostile, clear=False), patch(
            "ironshield.posture.windows_sources.subprocess.Popen",
            return_value=process,
        ) as popen:
            output = _execute_command((r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",), 1, None)

        self.assertEqual(output.returncode, 0)
        kwargs = popen.call_args.kwargs
        self.assertFalse(kwargs["shell"])
        self.assertNotIn("attacker", kwargs["cwd"].casefold())
        self.assertNotIn("attacker", kwargs["env"]["PATH"].casefold())
        self.assertNotIn("attacker", kwargs["env"]["PSModulePath"].casefold())
        self.assertNotIn("COR_ENABLE_PROFILING", kwargs["env"])
        self.assertNotIn("COR_PROFILER_PATH", kwargs["env"])

    def test_read_scripts_use_only_module_qualified_commands(self) -> None:
        combined = "\n".join(READ_ONLY_POWERSHELL_SCRIPTS.values())
        for command in (
            r"CimCmdlets\Get-CimInstance",
            r"Microsoft.PowerShell.Management\Get-ItemProperty",
            r"Microsoft.PowerShell.Utility\ConvertTo-Json",
            r"Defender\Get-MpComputerStatus",
            r"Defender\Get-MpPreference",
            r"SecureBoot\Confirm-SecureBootUEFI",
            r"NetSecurity\Get-NetFirewallProfile",
            r"ProcessMitigations\Get-ProcessMitigation",
            r"BitLocker\Get-BitLockerVolume",
            r"Microsoft.PowerShell.Management\Test-Path",
        ):
            self.assertIn(command, combined)
        for unqualified in (
            "Get-CimInstance",
            "Get-ItemProperty",
            "ConvertTo-Json",
            "Select-Object",
            "Get-MpComputerStatus",
            "Get-MpPreference",
            "Confirm-SecureBootUEFI",
            "Get-NetFirewallProfile",
            "Get-ProcessMitigation",
        ):
            self.assertIsNone(
                re.search(rf"(?<!\\)\b{re.escape(unqualified)}\b", combined),
                f"PowerShell command must be module-qualified: {unqualified}",
            )

        environment = _powershell_environment()
        self.assertTrue(environment["PSModulePath"].casefold().endswith(r"\windowspowershell\v1.0\modules"))

    def test_unknown_query_cannot_inject_script_text(self) -> None:
        source = PowerShellJsonSource(platform="nt", executor=lambda *_: CommandOutput(0, "{}"))

        with self.assertRaises(ValueError):
            source.query("defender_status; Set-MpPreference -DisableRealtimeMonitoring $true")
        with self.assertRaises(ValueError):
            RegistryValueSource(platform="nt", registry_module=_FakeWinreg()).query(
                r"fast_startup\..\SomeWritableKey"
            )

    def test_powershell_failures_are_explicit_and_cancellation_skips_execution(self) -> None:
        malformed = PowerShellJsonSource(
            platform="nt",
            executor=lambda *_: CommandOutput(0, "not-json"),
        ).query("defender_status")
        denied = PowerShellJsonSource(
            platform="nt",
            executor=lambda *_: CommandOutput(1, stderr="Access is denied."),
        ).query("defender_status")

        def timeout_executor(*_):
            raise _CommandTimedOut

        timed_out = PowerShellJsonSource(platform="nt", executor=timeout_executor).query("defender_status")
        calls = 0

        def must_not_run(*_):
            nonlocal calls
            calls += 1
            return CommandOutput(0, "{}")

        cancel = threading.Event()
        cancel.set()
        cancelled = PowerShellJsonSource(platform="nt", executor=must_not_run).query("defender_status", cancel)
        unsupported = PowerShellJsonSource(platform="posix", executor=must_not_run).query("defender_status")

        self.assertEqual(malformed.status, SourceStatus.MALFORMED)
        self.assertEqual(denied.status, SourceStatus.PERMISSION_LIMITED)
        self.assertEqual(timed_out.status, SourceStatus.TIMEOUT)
        self.assertEqual(cancelled.status, SourceStatus.CANCELLED)
        self.assertEqual(unsupported.status, SourceStatus.UNSUPPORTED)
        self.assertEqual(calls, 0)

    def test_registry_adapter_uses_only_read_access_and_fixed_hklm_locations(self) -> None:
        fake = _FakeWinreg(value=1)
        source = RegistryValueSource(platform="nt", registry_module=fake)

        result = source.query("fast_startup")

        self.assertEqual(result.status, SourceStatus.COLLECTED)
        self.assertEqual(result.data["value"], 1)
        self.assertEqual(len(fake.open_calls), 1)
        root, subkey, reserved, access = fake.open_calls[0]
        self.assertIs(root, fake.HKEY_LOCAL_MACHINE)
        self.assertEqual(reserved, 0)
        self.assertEqual(access, fake.KEY_READ | fake.KEY_WOW64_64KEY)
        self.assertNotEqual(access, fake.KEY_WRITE)
        self.assertEqual(subkey, READ_ONLY_REGISTRY_QUERIES["fast_startup"].subkey)

    def test_registry_missing_and_permission_limited_are_not_reported_as_disabled(self) -> None:
        missing = RegistryValueSource(
            platform="nt",
            registry_module=_FakeWinreg(error=FileNotFoundError(2, "missing")),
        ).query("smartscreen_shell")
        denied = RegistryValueSource(
            platform="nt",
            registry_module=_FakeWinreg(error=PermissionError(5, "Access is denied")),
        ).query("lsa_run_as_ppl")

        self.assertEqual(missing.status, SourceStatus.COLLECTED)
        self.assertFalse(missing.data["found"])
        self.assertIsNone(missing.data["value"])
        self.assertEqual(denied.status, SourceStatus.PERMISSION_LIMITED)
        self.assertIsNone(denied.data)


if __name__ == "__main__":
    unittest.main()
