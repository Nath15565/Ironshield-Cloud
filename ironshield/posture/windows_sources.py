from __future__ import annotations

import json
import ntpath
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol


class SourceStatus(str, Enum):
    """Outcome of a read-only Windows source query."""

    COLLECTED = "Collected"
    PARTIAL = "Partial"
    UNSUPPORTED = "Unsupported"
    TIMEOUT = "Timeout"
    PERMISSION_LIMITED = "Permission limited"
    MALFORMED = "Malformed"
    UNAVAILABLE = "Unavailable"
    CANCELLED = "Cancelled"


@dataclass(frozen=True)
class SourceResult:
    source: str
    status: SourceStatus
    data: Any = None
    detail: str = ""
    error_code: int | None = None

    @property
    def collected(self) -> bool:
        return self.status is SourceStatus.COLLECTED


class CancellationSignal(Protocol):
    def is_set(self) -> bool: ...


class WindowsSource(Protocol):
    def query(
        self,
        query_id: str,
        cancel_event: CancellationSignal | None = None,
    ) -> SourceResult: ...


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandExecutor = Callable[[tuple[str, ...], float, CancellationSignal | None], CommandOutput]


class _CommandTimedOut(RuntimeError):
    pass


class _CommandCancelled(RuntimeError):
    pass


# These scripts are intentionally fixed. Callers select an identifier; they cannot
# supply or interpolate script text. Every command is a documented read operation.
_POWERSHELL_SCRIPTS = {
    "machine_context": (
        "$os=CimCmdlets\\Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop; "
        "$cs=CimCmdlets\\Get-CimInstance -ClassName 'Win32_ComputerSystem' -ErrorAction Stop; "
        "$machineGuid=(Microsoft.PowerShell.Management\\Get-ItemProperty -LiteralPath "
        "'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography' "
        "-Name 'MachineGuid' -ErrorAction SilentlyContinue).MachineGuid; "
        "[PSCustomObject]@{"
        "ComputerName=$cs.Name;"
        "Architecture=$os.OSArchitecture;"
        "WindowsCaption=$os.Caption;"
        "WindowsVersion=$os.Version;"
        "WindowsBuild=$os.BuildNumber;"
        "LastBootUpTime=$os.LastBootUpTime;"
        "MachineGuid=$machineGuid"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress"
    ),
    "defender_status": (
        "$s=Defender\\Get-MpComputerStatus -ErrorAction Stop; "
        "[PSCustomObject]@{"
        "AntivirusEnabled=$s.AntivirusEnabled;"
        "RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;"
        "BehaviorMonitorEnabled=$s.BehaviorMonitorEnabled;"
        "IoavProtectionEnabled=$s.IoavProtectionEnabled;"
        "IsTamperProtected=$s.IsTamperProtected;"
        "TamperProtectionSource=$s.TamperProtectionSource;"
        "AMRunningMode=$s.AMRunningMode;"
        "AntivirusSignatureVersion=$s.AntivirusSignatureVersion;"
        "AntivirusSignatureAge=$s.AntivirusSignatureAge;"
        "AntivirusSignatureLastUpdated=$s.AntivirusSignatureLastUpdated;"
        "QuickScanAge=$s.QuickScanAge;"
        "FullScanAge=$s.FullScanAge;"
        "QuickScanStartTime=$s.QuickScanStartTime;"
        "QuickScanEndTime=$s.QuickScanEndTime;"
        "FullScanStartTime=$s.FullScanStartTime;"
        "FullScanEndTime=$s.FullScanEndTime"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress"
    ),
    "defender_preferences": (
        "$p=Defender\\Get-MpPreference -ErrorAction Stop; "
        "[PSCustomObject]@{"
        "MAPSReporting=$p.MAPSReporting;"
        "SubmitSamplesConsent=$p.SubmitSamplesConsent;"
        "DisableBlockAtFirstSeen=$p.DisableBlockAtFirstSeen;"
        "EnableControlledFolderAccess=$p.EnableControlledFolderAccess;"
        "ExclusionPath=@($p.ExclusionPath);"
        "ExclusionExtension=@($p.ExclusionExtension);"
        "ExclusionProcess=@($p.ExclusionProcess)"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 5 -Compress"
    ),
    "device_guard": (
        "CimCmdlets\\Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' "
        "-ClassName 'Win32_DeviceGuard' -ErrorAction Stop | "
        "Microsoft.PowerShell.Utility\\Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,"
        "SecurityServicesRunning,RequiredSecurityProperties,AvailableSecurityProperties,"
        "CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus | "
        "Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 6 -Compress"
    ),
    "secure_boot": (
        "$enabled=SecureBoot\\Confirm-SecureBootUEFI -ErrorAction Stop; "
        "if ($enabled -isnot [bool]) { throw 'Secure Boot query returned no boolean state.' }; "
        "[PSCustomObject]@{SecureBootEnabled=$enabled} | "
        "Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress"
    ),
    "firewall_profiles": (
        "$profiles=@(NetSecurity\\Get-NetFirewallProfile -ErrorAction Stop | "
        "Microsoft.PowerShell.Utility\\Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,"
        "PolicyStoreSourceType); Microsoft.PowerShell.Utility\\ConvertTo-Json -InputObject $profiles -Depth 5 -Compress"
    ),
    "exploit_protection": (
        "ProcessMitigations\\Get-ProcessMitigation -System -ErrorAction Stop | "
        "Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 12 -Compress"
    ),
    "antivirus_providers": (
        "$providers=@(CimCmdlets\\Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' "
        "-ErrorAction Stop | Microsoft.PowerShell.Utility\\Select-Object displayName,instanceGuid,pathToSignedProductExe,"
        "pathToSignedReportingExe,productState,timestamp); "
        "Microsoft.PowerShell.Utility\\ConvertTo-Json -InputObject $providers -Depth 5 -Compress"
    ),
    "windows_update": (
        "$session=[Activator]::CreateInstance([type]::GetTypeFromProgID('Microsoft.Update.Session')); "
        "$searcher=$session.CreateUpdateSearcher(); "
        "$result=$searcher.Search(\"IsInstalled=0 and IsHidden=0\"); "
        "$updates=@(); $rebootCount=0; "
        "for($i=0;$i -lt $result.Updates.Count;$i++){"
        "$u=$result.Updates.Item($i);"
        "$requiresRestart=[bool]$u.RebootRequired;"
        "if($requiresRestart){$rebootCount++};"
        "$updates+=[PSCustomObject]@{Title=$u.Title;RebootRequired=$requiresRestart}"
        "}; "
        "$last=CimCmdlets\\Get-CimInstance -ClassName 'Win32_QuickFixEngineering' -ErrorAction SilentlyContinue | "
        "Microsoft.PowerShell.Utility\\Sort-Object InstalledOn -Descending | "
        "Microsoft.PowerShell.Utility\\Select-Object -First 1 HotFixID,Description,InstalledOn; "
        "[PSCustomObject]@{"
        "PendingCount=[int]$result.Updates.Count;"
        "RebootRequiredCount=[int]$rebootCount;"
        "PendingTitles=@($updates | Microsoft.PowerShell.Utility\\Select-Object -ExpandProperty Title);"
        "LastSuccessfulUpdateId=$last.HotFixID;"
        "LastSuccessfulUpdateTitle=$last.Description;"
        "LastSuccessfulUpdateTime=$last.InstalledOn"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 5 -Compress"
    ),
    "pending_restart": (
        "$cbs=Microsoft.PowerShell.Management\\Test-Path -LiteralPath "
        "'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'; "
        "$wu=Microsoft.PowerShell.Management\\Test-Path -LiteralPath "
        "'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'; "
        "$session=Microsoft.PowerShell.Management\\Get-ItemProperty -LiteralPath "
        "'Registry::HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' "
        "-Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue; "
        "$volatile=Microsoft.PowerShell.Management\\Get-ItemProperty -LiteralPath "
        "'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Updates' "
        "-Name 'UpdateExeVolatile' -ErrorAction SilentlyContinue; "
        "$fileRename=$null -ne $session.PendingFileRenameOperations; "
        "$updateVolatile=0 -ne [int]($volatile.UpdateExeVolatile); "
        "[PSCustomObject]@{"
        "PendingRestart=[bool]($cbs -or $wu -or $fileRename -or $updateVolatile);"
        "ComponentBasedServicing=[bool]$cbs;"
        "WindowsUpdate=[bool]$wu;"
        "PendingFileRename=[bool]$fileRename;"
        "UpdateExeVolatile=[bool]$updateVolatile"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress"
    ),
    "bitlocker_os_volume": (
        "$os=CimCmdlets\\Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop; "
        "$v=BitLocker\\Get-BitLockerVolume -MountPoint $os.SystemDrive -ErrorAction Stop; "
        "[PSCustomObject]@{"
        "Applicable=$true;"
        "MountPoint=$v.MountPoint;"
        "VolumeType=[string]$v.VolumeType;"
        "VolumeStatus=[string]$v.VolumeStatus;"
        "ProtectionStatus=[string]$v.ProtectionStatus;"
        "EncryptionPercentage=[int]$v.EncryptionPercentage;"
        "EncryptionMethod=[string]$v.EncryptionMethod"
        "} | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress"
    ),
}

from ..windows_companion_sources import SCRIPTS as _COMPANION_READ_SCRIPTS
_POWERSHELL_SCRIPTS.update(_COMPANION_READ_SCRIPTS)

# A cmdlet can write an error and still leave the process exit code at zero.
# Stop inside a try block so missing output cannot be cast to false/zero downstream.
READ_ONLY_POWERSHELL_SCRIPTS: Mapping[str, str] = MappingProxyType({
    key: "$ErrorActionPreference='Stop'; try { " + script +
         " } catch { [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }"
    for key, script in _POWERSHELL_SCRIPTS.items()
})


class PowerShellJsonSource:
    """Run fixed read-only PowerShell queries and normalize their JSON output."""

    def __init__(
        self,
        *,
        platform: str | None = None,
        executable: str | None = None,
        timeout_seconds: float = 10.0,
        executor: CommandExecutor | None = None,
    ) -> None:
        self.platform = platform or os.name
        self.executable = executable or (
            _trusted_powershell_executable() if self.platform == "nt" else "powershell"
        )
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self._executor = executor or _execute_command

    def query(
        self,
        query_id: str,
        cancel_event: CancellationSignal | None = None,
    ) -> SourceResult:
        if query_id not in READ_ONLY_POWERSHELL_SCRIPTS:
            raise ValueError(f"PowerShell query is not allowlisted: {query_id}")
        source = f"powershell:{query_id}"
        if self.platform != "nt":
            return SourceResult(source, SourceStatus.UNSUPPORTED, detail="Windows PowerShell source is available only on Windows.")
        if _is_cancelled(cancel_event):
            return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled before the query started.")

        command = (
            self.executable,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            READ_ONLY_POWERSHELL_SCRIPTS[query_id],
        )
        try:
            output = self._executor(command, self.timeout_seconds, cancel_event)
        except _CommandCancelled:
            return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled while the query was running.")
        except _CommandTimedOut:
            return SourceResult(source, SourceStatus.TIMEOUT, detail=f"Read-only query exceeded {self.timeout_seconds:g} seconds.")
        except (FileNotFoundError, ModuleNotFoundError) as exc:
            return SourceResult(source, SourceStatus.UNSUPPORTED, detail=f"PowerShell is unavailable: {exc}")
        except PermissionError as exc:
            return SourceResult(source, SourceStatus.PERMISSION_LIMITED, detail=str(exc), error_code=_error_code(exc))
        except OSError as exc:
            return SourceResult(source, _status_for_error(str(exc)), detail=str(exc), error_code=_error_code(exc))

        if _is_cancelled(cancel_event):
            return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled after the query completed.")
        if output.returncode != 0 or output.stderr.strip():
            detail = (output.stderr or output.stdout).strip() or f"PowerShell exited with code {output.returncode}."
            return SourceResult(source, _status_for_error(detail), detail=detail[:500], error_code=output.returncode)

        raw = output.stdout.lstrip("\ufeff").strip()
        if len(raw) > 8 * 1024 * 1024:
            return SourceResult(source, SourceStatus.MALFORMED, detail="Read-only response exceeded the 8 MiB limit.")
        if not raw:
            return SourceResult(source, SourceStatus.MALFORMED, detail="PowerShell returned no JSON data.")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return SourceResult(source, SourceStatus.MALFORMED, detail=f"PowerShell returned malformed JSON: {exc}")
        if not isinstance(payload, (dict, list)):
            return SourceResult(source, SourceStatus.MALFORMED, detail="PowerShell JSON root must be an object or array.")
        return SourceResult(source, SourceStatus.COLLECTED, data=payload, detail="Read-only query completed.")


@dataclass(frozen=True)
class RegistryQuery:
    root_name: str
    subkey: str
    value_name: str


_REGISTRY_QUERIES = {
    "secure_boot_state": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ),
    "hvci_enabled": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    ),
    "lsa_run_as_ppl": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
    ),
    "lsa_run_as_ppl_boot": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPLBoot",
    ),
    "vbs_enabled": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    ),
    "vulnerable_driver_blocklist": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\CI\Config",
        "VulnerableDriverBlocklistEnable",
    ),
    "smartscreen_policy_enabled": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
    ),
    "smartscreen_policy_level": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "ShellSmartScreenLevel",
    ),
    "smartscreen_shell": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    ),
    "fast_startup": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled",
    ),
    "uac_enable_lua": RegistryQuery(
        "HKEY_LOCAL_MACHINE",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    ),
}

READ_ONLY_REGISTRY_QUERIES: Mapping[str, RegistryQuery] = MappingProxyType(_REGISTRY_QUERIES)


class RegistryValueSource:
    """Read fixed HKLM values without creating or modifying registry state."""

    def __init__(self, *, platform: str | None = None, registry_module: Any | None = None) -> None:
        self.platform = platform or os.name
        self._registry_module = registry_module

    def query(
        self,
        query_id: str,
        cancel_event: CancellationSignal | None = None,
    ) -> SourceResult:
        if query_id not in READ_ONLY_REGISTRY_QUERIES:
            raise ValueError(f"Registry query is not allowlisted: {query_id}")
        source = f"registry:{query_id}"
        if self.platform != "nt":
            return SourceResult(source, SourceStatus.UNSUPPORTED, detail="Windows registry source is available only on Windows.")
        if _is_cancelled(cancel_event):
            return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled before the registry read.")
        try:
            winreg = self._registry_module
            if winreg is None:
                import winreg as imported_winreg

                winreg = imported_winreg
            spec = READ_ONLY_REGISTRY_QUERIES[query_id]
            root = getattr(winreg, spec.root_name)
            access = int(winreg.KEY_READ)
            access |= int(getattr(winreg, "KEY_WOW64_64KEY", 0))
            with winreg.OpenKey(root, spec.subkey, 0, access) as key:
                value, value_type = winreg.QueryValueEx(key, spec.value_name)
        except (FileNotFoundError, KeyError):
            return SourceResult(
                source,
                SourceStatus.COLLECTED,
                data={"found": False, "value": None, "value_type": None},
                detail="Registry value is not configured.",
            )
        except PermissionError as exc:
            return SourceResult(source, SourceStatus.PERMISSION_LIMITED, detail=str(exc), error_code=_error_code(exc))
        except OSError as exc:
            code = _error_code(exc)
            if code in {2, 3}:
                return SourceResult(
                    source,
                    SourceStatus.COLLECTED,
                    data={"found": False, "value": None, "value_type": None},
                    detail="Registry value is not configured.",
                )
            return SourceResult(source, _status_for_error(str(exc)), detail=str(exc), error_code=code)
        except (AttributeError, ImportError) as exc:
            return SourceResult(source, SourceStatus.UNSUPPORTED, detail=f"Windows registry API is unavailable: {exc}")

        if _is_cancelled(cancel_event):
            return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled after the registry read.")
        return SourceResult(
            source,
            SourceStatus.COLLECTED,
            data={"found": True, "value": value, "value_type": value_type},
            detail="Registry value read successfully.",
        )


def _execute_command(
    command: tuple[str, ...],
    timeout_seconds: float,
    cancel_event: CancellationSignal | None,
) -> CommandOutput:
    creationflags = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if os.name == "nt" else 0
    trusted_environment = _powershell_environment() if os.name == "nt" else None
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=creationflags,
        cwd=_trusted_system_directory() if os.name == "nt" else None,
        env=trusted_environment,
        shell=False,
    )
    deadline = time.monotonic() + timeout_seconds
    while True:
        if _is_cancelled(cancel_event):
            process.kill()
            process.communicate()
            raise _CommandCancelled
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            process.kill()
            process.communicate()
            raise _CommandTimedOut
        try:
            stdout, stderr = process.communicate(timeout=min(0.1, remaining))
            return CommandOutput(process.returncode or 0, stdout or "", stderr or "")
        except subprocess.TimeoutExpired:
            continue


def _is_cancelled(cancel_event: CancellationSignal | None) -> bool:
    return bool(cancel_event is not None and cancel_event.is_set())


def _trusted_powershell_executable() -> str:
    """Return the inbox Windows PowerShell executable without PATH lookup."""

    return ntpath.join(
        _trusted_system_directory(),
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )


def _trusted_system_directory() -> str:
    from ..windows_launch import trusted_system_directory
    return trusted_system_directory()


def _powershell_environment() -> dict[str, str]:
    from ..windows_launch import trusted_environment
    return trusted_environment()


def _error_code(exc: BaseException) -> int | None:
    return getattr(exc, "winerror", None) or getattr(exc, "errno", None)


def _status_for_error(detail: str) -> SourceStatus:
    normalized = detail.casefold()
    if any(marker in normalized for marker in ("access is denied", "access was denied", "access denied", "unauthorizedaccess", "requires elevation", "permission denied")):
        return SourceStatus.PERMISSION_LIMITED
    if any(marker in normalized for marker in ("not supported", "not recognized", "cannot find the path", "invalid namespace", "invalid class")):
        return SourceStatus.UNSUPPORTED
    return SourceStatus.UNAVAILABLE
