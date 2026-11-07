from __future__ import annotations

import csv
import json
import os
import shlex
import subprocess
from .windows_launch import trusted_executable, launch_options
from io import StringIO
from pathlib import Path

from .models import AuditItem, DetectionReason, ProcessItem, risk_level
from .signature import SignatureChecker
from .providers import CollectionItems, provider_collected, provider_partial, provider_failed, provider_unsupported
from .identity import utc_timestamp


EXECUTABLE_SUFFIXES = {".exe", ".dll", ".sys", ".msi", ".scr", ".cpl", ".com"}
SUSPICIOUS_PATH_MARKERS = (
    "\\appdata\\roaming\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\startup\\",
    "\\$recycle.bin\\",
)


class StartupAuditor:
    def __init__(self, signature_checker: SignatureChecker | None = None) -> None:
        self.signature_checker = signature_checker or SignatureChecker()

    def audit(self) -> list[AuditItem]:
        items: list[AuditItem] = []
        self._collection_errors = []
        statuses = []
        if os.name != "nt":
            return CollectionItems(statuses=[provider_unsupported("startup_audit", "Windows startup providers are unavailable.")])
        for name in ("_registry_run_items", "_startup_folder_items", "_winlogon_items",
                     "_ifeo_debuggers", "_appinit_dlls", "_service_image_paths"):
            collect = getattr(self, name)
            before = len(self._collection_errors)
            try:
                items.extend(collect())
            except (OSError, ValueError) as exc:
                self._collection_errors.append(str(exc))
            errors = self._collection_errors[before:]
            statuses.append(provider_partial(name, "; ".join(errors)) if errors else
                            provider_collected(name))
        return CollectionItems(sorted(items, key=lambda item: (-item.risk_score, item.name.casefold())), statuses)

    def _record_error(self, exc):
        if not isinstance(exc, FileNotFoundError):
            if not hasattr(self, "_collection_errors"):
                self._collection_errors = []
            self._collection_errors.append(str(exc))

    def _registry_run_items(self) -> list[AuditItem]:
        if os.name != "nt":
            return []
        import winreg

        locations = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            (
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                "HKCU Explorer Policy Run",
            ),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                "HKLM Explorer Policy Run",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "HKLM WOW6432 Run",
            ),
        ]
        items: list[AuditItem] = []
        for root, subkey, label in locations:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    _, count, _ = winreg.QueryInfoKey(key)
                    for index in range(count):
                        name, value, _ = winreg.EnumValue(key, index)
                        items.append(self._evaluate_startup_item(str(name), label, str(value)))
            except OSError as exc:
                self._record_error(exc)
                continue
        return items

    def _winlogon_items(self) -> list[AuditItem]:
        if os.name != "nt":
            return []
        import winreg

        items: list[AuditItem] = []
        subkey = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        for value_name in ("Shell", "Userinit"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                    value, _ = winreg.QueryValueEx(key, value_name)
            except OSError as exc:
                self._record_error(exc)
                continue
            command = str(value)
            if value_name == "Shell" and command.casefold().strip() in {"explorer.exe", "explorer"}:
                continue
            items.append(self._evaluate_startup_item(value_name, f"HKLM Winlogon {value_name}", command))
        return items

    def _ifeo_debuggers(self) -> list[AuditItem]:
        if os.name != "nt":
            return []
        import winreg

        items: list[AuditItem] = []
        subkey = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as root:
                count, _, _ = winreg.QueryInfoKey(root)
                for index in range(count):
                    child_name = winreg.EnumKey(root, index)
                    try:
                        with winreg.OpenKey(root, child_name) as child:
                            debugger, _ = winreg.QueryValueEx(child, "Debugger")
                    except OSError as exc:
                        self._record_error(exc)
                        continue
                    items.append(self._evaluate_startup_item(child_name, "HKLM IFEO Debugger", str(debugger)))
        except OSError as exc:
            self._record_error(exc)
            return []
        return items

    def _appinit_dlls(self) -> list[AuditItem]:
        if os.name != "nt":
            return []
        import winreg

        items: list[AuditItem] = []
        locations = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "HKLM AppInit_DLLs"),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
                "HKLM WOW6432 AppInit_DLLs",
            ),
        ]
        for root, subkey, label in locations:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    value, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
            except OSError as exc:
                self._record_error(exc)
                continue
            for dll in str(value).split():
                if dll:
                    items.append(self._evaluate_startup_item(Path(dll).name, label, dll))
        return items

    def _service_image_paths(self) -> list[AuditItem]:
        if os.name != "nt":
            return []
        import winreg

        items: list[AuditItem] = []
        subkey = r"SYSTEM\CurrentControlSet\Services"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as root:
                count, _, _ = winreg.QueryInfoKey(root)
                for index in range(count):
                    service_name = winreg.EnumKey(root, index)
                    try:
                        with winreg.OpenKey(root, service_name) as service:
                            image_path, _ = winreg.QueryValueEx(service, "ImagePath")
                    except OSError as exc:
                        self._record_error(exc)
                        continue
                    command = str(image_path)
                    if command_looks_suspicious(command):
                        items.append(self._evaluate_startup_item(service_name, "HKLM Service ImagePath", command))
        except OSError as exc:
            self._record_error(exc)
            return []
        return items

    def _startup_folder_items(self) -> list[AuditItem]:
        folders = []
        appdata = os.environ.get("APPDATA")
        programdata = os.environ.get("PROGRAMDATA")
        if appdata:
            folders.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        if programdata:
            folders.append(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp")
        items: list[AuditItem] = []
        for folder in folders:
            try:
                folder.stat()
            except FileNotFoundError:
                continue
            for path in folder.iterdir():
                if path.is_file():
                    items.append(self._evaluate_startup_item(path.name, f"Startup folder: {folder}", str(path)))
        return items

    def _evaluate_startup_item(self, name: str, location: str, command: str) -> AuditItem:
        resolved = resolve_command_path(command)
        return build_audit_item(name, location, command, resolved, self.signature_checker)


class ProcessSnapshot:
    def __init__(self, signature_checker: SignatureChecker | None = None, timeout_seconds: float = 12.0) -> None:
        self.signature_checker = signature_checker or SignatureChecker()
        self.timeout_seconds = timeout_seconds

    def collect(self) -> list[ProcessItem]:
        if os.name != "nt":
            return CollectionItems(statuses=[provider_unsupported("process_snapshot", "Windows process provider unavailable.")])
        try:
            items = self._collect_powershell()
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            items = []
        if items:
            limited = sum(not item.executable_path for item in items)
            status = provider_partial("process_snapshot", f"Collected {len(items)} processes; {limited} without readable paths.") if limited else provider_collected("process_snapshot")
            return CollectionItems(sorted(items, key=lambda item: (-item.risk_score, item.name.casefold())), [status])
        items = self._collect_tasklist()
        if items:
            return CollectionItems(sorted(items, key=lambda item: (-item.risk_score, item.name.casefold())),
                [provider_partial("process_snapshot", "Primary process provider failed; fallback has no executable paths or command lines.")])
        return CollectionItems(statuses=[provider_failed("process_snapshot", "Both process providers failed or returned an unusable empty response.")])

    def _collect_powershell(self) -> list[ProcessItem]:
        command = [
            trusted_executable("powershell"),
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            (
                "Get-CimInstance Win32_Process | "
                "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CSName,"
                "@{Name='CreationTimeUtc';Expression={if ($_.CreationDate) {$_.CreationDate.ToUniversalTime().ToString('o')}}} | "
                "ConvertTo-Json -Depth 2 -Compress"
            ),
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False, **launch_options(),
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        if completed.returncode != 0 or not completed.stdout.strip():
            return []
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return []
        if isinstance(payload, dict):
            payload = [payload]
        items: list[ProcessItem] = []
        for row in payload:
            path = row.get("ExecutablePath")
            pid = int(row.get("ProcessId") or 0)
            parent_pid = int(row.get("ParentProcessId") or 0) or None
            name = str(row.get("Name") or "")
            command_line = row.get("CommandLine")
            items.append(build_process_item(pid, name, path, self.signature_checker, parent_pid=parent_pid,
                command_line=command_line, process_created_at=utc_timestamp(row.get("CreationTimeUtc")) or None,
                computer=str(row.get("CSName") or "") or None))
        populate_parent_process_fields(items)
        return items

    def _collect_tasklist(self) -> list[ProcessItem]:
        try:
            completed = subprocess.run(
                [trusted_executable("tasklist"), "/fo", "csv", "/nh"],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False, **launch_options(),
            )
        except (OSError, subprocess.TimeoutExpired):
            return []
        if completed.returncode != 0:
            return []
        items: list[ProcessItem] = []
        for row in csv.reader(StringIO(completed.stdout)):
            if len(row) >= 2:
                try:
                    pid = int(row[1])
                except ValueError:
                    pid = 0
                items.append(ProcessItem(pid=pid, name=row[0], executable_path=None, risk_score=0, risk_level="Clean"))
        return items


def build_audit_item(
    name: str,
    location: str,
    command: str,
    resolved: Path | None,
    signature_checker: SignatureChecker,
) -> AuditItem:
    reasons, signature_status, signer = evaluate_path_context(resolved, signature_checker)
    score = min(100, sum(reason.score for reason in reasons))
    return AuditItem(
        name=name,
        location=location,
        command=command,
        resolved_path=str(resolved) if resolved else None,
        exists=bool(resolved and resolved.exists()),
        risk_score=score,
        risk_level=risk_level(score),
        reasons=reasons,
        signature_status=signature_status,
        signer=signer,
    )


def build_process_item(
    pid: int,
    name: str,
    executable_path: str | None,
    signature_checker: SignatureChecker,
    parent_pid: int | None = None,
    command_line: str | None = None,
    process_created_at: str | None = None,
    computer: str | None = None,
) -> ProcessItem:
    path = Path(executable_path) if executable_path else None
    reasons, signature_status, signer = evaluate_path_context(path, signature_checker)
    score = min(100, sum(reason.score for reason in reasons))
    return ProcessItem(
        pid=pid,
        name=name,
        executable_path=executable_path,
        risk_score=score,
        risk_level=risk_level(score),
        reasons=reasons,
        signature_status=signature_status,
        signer=signer,
        parent_pid=parent_pid,
        command_line=command_line,
        process_created_at=process_created_at,
        computer=computer,
    )


def populate_parent_process_fields(items: list[ProcessItem]) -> None:
    by_pid = {item.pid: item for item in items if item.pid}
    for item in items:
        if not item.parent_pid:
            continue
        parent = by_pid.get(item.parent_pid)
        if parent is None:
            continue
        parent_created = utc_timestamp(parent.process_created_at)
        child_created = utc_timestamp(item.process_created_at)
        if not parent_created or not child_created or parent_created.rstrip("Z") > child_created.rstrip("Z"):
            continue
        item.parent_name = parent.name
        item.parent_path = parent.executable_path
        item.parent_process_created_at = parent.process_created_at


def evaluate_path_context(
    path: Path | None,
    signature_checker: SignatureChecker,
) -> tuple[list[DetectionReason], str | None, str | None]:
    reasons: list[DetectionReason] = []
    signature_status = None
    signer = None
    if path is None:
        return reasons, signature_status, signer
    if not path.exists():
        reasons.append(
            DetectionReason(
                "missing_target",
                "Missing target",
                "Startup command or process path could not be resolved to an existing file.",
                10,
            )
        )
    if has_suspicious_path(path):
        reasons.append(
            DetectionReason(
                "suspicious_path",
                "Suspicious path",
                "Item runs from a location commonly abused for persistence or staging.",
                20,
            )
        )
    if path.suffix.lower() in EXECUTABLE_SUFFIXES and path.exists():
        signature = signature_checker.check(path)
        signature_status = signature.status
        signer = signature.signer
        if signature.status == "NotSigned":
            reasons.append(
                DetectionReason(
                    "unsigned_file",
                    "Unsigned file",
                    "Executable has no Authenticode signature. This is context, not a verdict.",
                    15,
                )
            )
        elif signature.signed is False:
            reasons.append(
                DetectionReason(
                    "invalid_signature",
                    "Invalid signature",
                    f"Authenticode status is {signature.status}.",
                    30,
                )
            )
    return reasons, signature_status, signer


def has_suspicious_path(path: Path) -> bool:
    normalized = str(path).casefold().replace("/", "\\")
    return any(marker in normalized for marker in SUSPICIOUS_PATH_MARKERS)


def command_looks_suspicious(command: str) -> bool:
    normalized = command.casefold().replace("/", "\\")
    if any(marker in normalized for marker in SUSPICIOUS_PATH_MARKERS):
        return True
    suspicious_tools = (
        "powershell",
        "pwsh",
        "cmd.exe",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
    )
    return any(tool in normalized for tool in suspicious_tools)


def resolve_command_path(command: str) -> Path | None:
    expanded = os.path.expandvars(command).strip()
    if not expanded:
        return None
    if expanded.startswith("\""):
        end = expanded.find("\"", 1)
        if end > 1:
            return Path(expanded[1:end])
    try:
        parts = shlex.split(expanded, posix=False)
    except ValueError:
        parts = expanded.split()
    if not parts:
        return None
    first = parts[0].strip("\"")
    if first.casefold() in {"rundll32.exe", "regsvr32.exe", "mshta.exe", "powershell.exe", "wscript.exe", "cscript.exe"} and len(parts) > 1:
        second = parts[1].strip("\"").split(",", 1)[0]
        if second:
            return Path(second)
    return Path(first)


def list_removable_drives() -> list[Path]:
    if os.name != "nt":
        return []
    command = [
        trusted_executable("powershell"),
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object DeviceID | ConvertTo-Json -Compress",
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=6, check=False, **launch_options())
    except (OSError, subprocess.TimeoutExpired):
        return []
    if completed.returncode != 0 or not completed.stdout.strip():
        return []
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return []
    if isinstance(payload, dict):
        payload = [payload]
    drives = []
    for row in payload:
        device = row.get("DeviceID")
        if device:
            drives.append(Path(f"{device}\\"))
    return drives
