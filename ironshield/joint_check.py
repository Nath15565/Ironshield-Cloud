"""Single-file IronShield/Defender orchestration; samples are never executed."""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timezone
import json
import ntpath
import os
import re
from pathlib import Path
import stat
import subprocess
import threading
import time
import uuid

from .policy import PilotPolicy
from .safe_io import safe_write_text
from .scanner import MalwareRiskScanner, ScanCancelled, ScannerConfig
from .utils import sha256_file
from .locking import file_lock

SCHEMA = "ironshield.joint-check.v1"


def _now():
    return datetime.now(timezone.utc).isoformat()

COVERAGE = ("Defender exclusions, policy and inspection limits may restrict coverage. "
            "Detection history can arrive late. No reported detection is not a guarantee of safety.")

# User paths are passed as environment data, never interpolated into PowerShell code.
_HEADER = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Stamp($value) { if ($null -ne $value) { $value.ToUniversalTime().ToString('o') } else { $null } }
try {
'''
_FOOTER = r'''
} catch {
    $kind = 'failed'
    if (($_.Exception.HResult -band 0xffffffffL) -eq 2147942405) { $kind = 'permission_limited' }
    @{ok=$false; status=$kind; detail=$_.Exception.Message} | ConvertTo-Json -Compress
}
'''
_COVERAGE = r'''
function PathCoverage {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            return @{status='not_verified'; detail='Effective exclusions require administrator access.'}
        }
        $platform = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
        $candidates = @(Get-ChildItem -LiteralPath $platform -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+-\d+$' } |
            Sort-Object { [version]($_.Name -split '-')[0] } -Descending |
            ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' })
        $candidates += Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
        $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $exe) { throw 'Defender exclusion query is unavailable.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $exe
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation(?:,|$)') {
            throw 'Defender command signature could not be verified.'
        }
        $v = (Get-Item -LiteralPath $exe).VersionInfo
        if ([version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart) -lt [version]'4.18.2111.5') {
            throw 'This Defender platform does not support the exclusion query.'
        }
        $null = & $exe -CheckExclusion -Path $env:IRONSHIELD_JOINT_TARGET 2>&1
        $code = $LASTEXITCODE
        if ($code -eq 0) { return @{status='excluded'; detail='Defender reports this path excluded from scanning.'} }
        if ($code -eq 1) { return @{status='not_excluded'; detail='Defender reports this path is not excluded. This does not verify every protection or inspection limit.'} }
        throw "Defender exclusion query returned error $code."
    } catch { return @{status='not_verified'; detail=$_.Exception.Message} }
}
'''
_SNAPSHOT = _HEADER + _COVERAGE + r'''
    $s = Defender\Get-MpComputerStatus -ErrorAction Stop
    $target = $env:IRONSHIELD_JOINT_TARGET.Replace('/', '\')
    $records = @(Defender\Get-MpThreatDetection -ErrorAction Stop | ForEach-Object {
        $r = $_
        $resources = @($r.Resources | Where-Object {
            $match = $false
            foreach ($part in ($_ -split ';')) {
                if ($part -match '^(?:file|containerfile):(.+)$') {
                    if ($Matches[1].Replace('/', '\') -ieq $target) { $match = $true }
                }
            }
            $match
        })
        if ($resources.Count -gt 0) {
            if ($resources.Count -gt 50) { throw 'Detection resource limit exceeded.' }
            [PSCustomObject]@{
                DetectionID=[string]$r.DetectionID; ThreatID=[string]$r.ThreatID
                InitialDetectionTime=(Stamp $r.InitialDetectionTime)
                LastThreatStatusChangeTime=(Stamp $r.LastThreatStatusChangeTime)
                ThreatStatusID=$r.ThreatStatusID; ActionSuccess=$r.ActionSuccess
                AdditionalActionsBitMask=$r.AdditionalActionsBitMask; Resources=$resources
            }
        }
    } | Select-Object -First 201)
    if ($records.Count -gt 200) { throw 'Detection history limit exceeded.' }
    @{ok=$true; state=@{AntivirusEnabled=$s.AntivirusEnabled; AMRunningMode=[string]$s.AMRunningMode;
        RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled; SignatureVersion=[string]$s.AntivirusSignatureVersion};
        path_coverage=(PathCoverage); records=$records; observed_at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 8 -Compress
''' + _FOOTER
_SCAN = _HEADER + r'''
    Defender\Start-MpScan -ScanType CustomScan -ScanPath $env:IRONSHIELD_JOINT_TARGET -ErrorAction Stop
    @{ok=$true; completed=$true; finished_at=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress
''' + _FOOTER


class CheckStopped(Exception):
    def __init__(self, status: str):
        self.status = status
        super().__init__(status)


class Deadline:
    def __init__(self, cancel: threading.Event, seconds: float):
        self.cancel = cancel
        self.end = time.monotonic() + seconds

    def is_set(self):
        return self.cancel.is_set() or time.monotonic() >= self.end

    def check(self):
        if self.is_set():
            raise CheckStopped("cancelled" if self.cancel.is_set() else "timeout")


class DefenderClient:
    def _run(self, script: str, path: Path, deadline: Deadline) -> dict:
        deadline.check()
        if os.name != "nt":
            return {"ok": False, "status": "unavailable", "detail": "Microsoft Defender is available only on Windows."}
        executable = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        try:
            process = subprocess.Popen(
                [str(executable), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                env=dict(os.environ, IRONSHIELD_JOINT_TARGET=str(path)),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            try:
                while True:
                    deadline.check()
                    try:
                        output, error = process.communicate(timeout=0.2)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            except BaseException:
                process.kill()
                process.communicate()
                raise
            if process.returncode or len(output) > 1024 * 1024:
                return {"ok": False, "status": "failed", "detail": "Defender command failed or exceeded the response limit."}
            payload = json.loads(output.decode("utf-8-sig"))
            if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool):
                raise ValueError("Invalid Defender response")
            return payload
        except (OSError, ValueError, UnicodeError) as exc:
            return {"ok": False, "status": "unavailable", "detail": str(exc)[:500]}

    def snapshot(self, path: Path, deadline: Deadline) -> dict:
        return self._run(_SNAPSHOT, path, deadline)

    def scan(self, path: Path, deadline: Deadline) -> dict:
        return self._run(_SCAN, path, deadline)


def validate_target(path: Path, policy: PilotPolicy, *, allow_missing=False) -> Path:
    path = path.expanduser().absolute()
    if str(path).startswith(("\\\\", "//")) or ":" in str(path)[2:]:
        raise ValueError("Choose one local file, not a network path or alternate data stream.")
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if allow_missing:
                continue
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Choose a regular file without symbolic links or reparse points.")
    if path.exists() and not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("The combined check accepts one regular file, not a folder.")
    if not policy.permits_scan_path(path):
        raise ValueError("Managed policy does not permit this scan path.")
    return path.resolve(strict=not allow_missing)


def _identity(path: Path):
    s = path.stat()
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _date(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result if result.tzinfo is not None else None
    except (ValueError, TypeError):
        return None


def matches_target(record: dict, path: Path) -> bool:
    target = ntpath.normcase(ntpath.normpath(str(path)))
    for resource in record.get("Resources", []):
        for part in str(resource).split(";"):
            kind, _, value = part.partition(":")
            if kind.casefold() in {"file", "containerfile"} and ntpath.normcase(ntpath.normpath(value)) == target:
                return True
    return False


def correlate(before: list[dict], after: list[dict], path: Path, started: str, ended: str):
    """Path/time correlation, never proof that our scan caused a detection."""
    old = {r["DetectionID"]: r for r in before if r.get("DetectionID")}
    begin, end = _date(started), _date(ended)
    fresh, history = [], []
    for record in after:
        if not matches_target(record, path):
            continue
        previous = old.get(record.get("DetectionID"))
        timestamp = _date(record.get("LastThreatStatusChangeTime")) or _date(record.get("InitialDetectionTime"))
        changed = bool(record.get("DetectionID")) and previous != record
        if changed and timestamp and begin and end and begin <= timestamp <= end:
            fresh.append(record)
        else:
            history.append(record)
    after_ids = {r.get("DetectionID") for r in after}
    history.extend(r for r in before if r.get("DetectionID") not in after_ids and matches_target(r, path))
    return fresh, history


def _snapshot_valid(value):
    records = value.get("records")
    return (value.get("ok") is True and isinstance(value.get("state"), dict)
            and isinstance(records, list) and len(records) <= 200
            and all(isinstance(r, dict) and isinstance(r.get("Resources"), list)
                    and isinstance(r.get("DetectionID"), str) for r in records))


def _active(snapshot):
    state = snapshot["state"]
    return state.get("AntivirusEnabled") is True and state.get("AMRunningMode", "").casefold() in {"normal", "active"}


def path_coverage(snapshot):
    value = snapshot.get("path_coverage", {})
    if not isinstance(value, dict) or value.get("status") not in {"excluded", "not_excluded", "not_verified"}:
        return {"status": "not_verified", "detail": "Effective path exclusions could not be verified."}
    return value


def run_joint_check(path: Path, policy: PilotPolicy, *, client=None, scanner=None,
                    cancel=None, progress=None) -> dict:
    client = client or DefenderClient()
    scanner = scanner or MalwareRiskScanner(ScannerConfig(cache_enabled=False))
    scanner.config.archive_limits.timeout_seconds = float(policy.max_archive_seconds)
    deadline = Deadline(cancel or threading.Event(), min(policy.max_scan_seconds, 300))
    notify = progress or (lambda message: None)
    result = {"schema": SCHEMA, "id": uuid.uuid4().hex, "revision": 0, "path": str(path), "started_at": _now(),
              "finished_at": None, "policy_version": policy.policy_version, "ironshield": None,
              "file_state": "not_checked", "defender": {"status": "not_requested", "scan_requested": False,
                  "command_completed": False, "fresh_records": [], "historical_records": [],
                  "detail": "Defender has not checked this file in this session.", "coverage": COVERAGE}}
    defender = result["defender"]
    before = None
    try:
        path = validate_target(Path(path), policy)
        result["path"] = str(path)
        identity = _identity(path)
        result["file_identity"] = list(identity)
        # Capture before reading file contents: real-time protection may act during our read.
        if not policy.audit_only:
            notify("Checking Defender availability and existing records")
            before = client.snapshot(path, deadline)
            if _snapshot_valid(before):
                defender["state_before"] = before["state"]
                defender["baseline_records"] = before["records"]
                defender["path_coverage_before"] = path_coverage(before)
                defender["historical_records"] = [r for r in before["records"] if matches_target(r, path)]
            else:
                defender.update(status=before.get("status", "unavailable"), detail=before.get("detail", "Defender history could not be read reliably."))
        notify("Running IronShield analysis")
        finding = scanner.scan_file(path, use_cache=False, cancel_event=deadline)
        result["ironshield"] = finding.to_dict()
        result["file_state"] = "present"
        if policy.audit_only:
            defender.update(status="policy_blocked", detail="Audit policy permits static analysis only. Defender scans can take remediation actions.")
            return result
        if not before or not _snapshot_valid(before):
            return result
        if not _active(before):
            defender.update(status="unavailable", detail="Defender Antivirus is not confirmed active. No Defender scan was requested.")
            return result
        if path_coverage(before)["status"] == "excluded":
            defender.update(status="excluded", detail="Defender reports this path excluded. No Defender scan was requested; IronShield's result remains available.")
            return result
        ready = False
        try:
            validate_target(path, policy)
            ready = bool(finding.sha256) and not finding.error and _identity(path) == identity
            if ready:
                ready = sha256_file(path, cancel_event=deadline) == finding.sha256 and _identity(path) == identity
            result["file_state"] = "present" if ready else ("changed" if _identity(path) != identity else "unverified")
        except FileNotFoundError:
            result["file_state"] = "missing"
        if ready:
            deadline.check()
            notify("Requesting the Microsoft Defender file scan")
            defender["scan_requested"] = True
            response = client.scan(path, deadline)
            defender["command_completed"] = response.get("ok") is True and response.get("completed") is True
            defender.update(status="awaiting_records" if defender["command_completed"] else response.get("status", "failed"),
                            detail=response.get("detail", "Defender scan command completed." if defender["command_completed"] else "Defender did not confirm scan completion."))
        else:
            defender.update(status="target_unavailable", detail="The file changed or became unavailable before the Defender request. Checking Defender records for context.")
        notify("Reading Defender results")
        after = client.snapshot(path, deadline)
        if not _snapshot_valid(after):
            defender.update(status="results_unavailable", detail="Defender results could not be read reliably. " + after.get("detail", ""))
            return result
        defender["state_after"] = after["state"]
        defender["path_coverage_after"] = path_coverage(after)
        ended = _now()
        fresh, history = correlate(before["records"], after["records"], path, result["started_at"], ended)
        defender.update(fresh_records=fresh, historical_records=history, records_observed_at=ended)
        if fresh:
            defender.update(status="detection_reported", detail="Defender reported new or updated detection records for this path during the check. Real-time protection may have produced them.")
        elif defender["command_completed"] and _active(after):
            defender.update(status="no_matching_detection_reported", detail="Defender scan command completed; no new matching detection was reported at the time of this check.")
        elif defender["command_completed"]:
            defender.update(status="unavailable", detail="Defender's active protection state could not be confirmed after the scan.")
        if not fresh and path_coverage(after)["status"] == "excluded":
            defender.update(status="excluded", detail="Defender reported this path excluded after the request. Scan coverage is incomplete.")
        try:
            validate_target(path, policy)
            same = _identity(path) == identity and sha256_file(path, cancel_event=deadline) == finding.sha256 and _identity(path) == identity
            result["file_state"] = "unchanged" if same else "changed"
        except FileNotFoundError:
            result["file_state"] = "missing"
        if result["file_state"] in {"changed", "missing"} and not fresh:
            defender.update(status="target_changed", detail="The target changed or disappeared. No fresh Defender record explains this; a combined conclusion is unavailable.")
    except (CheckStopped, ScanCancelled) as exc:
        status = exc.status if isinstance(exc, CheckStopped) else ("cancelled" if deadline.cancel.is_set() else "timeout")
        defender.update(status=status, detail="IronShield stopped waiting. A Defender scan already requested may continue independently; check Windows Security for its outcome.")
    except (OSError, ValueError) as exc:
        defender.update(status="failed", detail=str(exc)[:500])
    finally:
        result["finished_at"] = _now()
        result["summary"], result["next_step"] = conclusion(result)
    return result


def conclusion(result: dict) -> tuple[str, str]:
    defender = result["defender"]
    fresh = defender.get("fresh_records", [])
    if fresh and result.get("file_state") == "changed":
        return "The file changed; Defender also reported a detection", "Review Windows Security. Earlier results cannot describe the replacement file."
    if fresh:
        acted = all(r.get("ActionSuccess") is True and r.get("ThreatStatusID") in {2, 3, 4, 6}
                    and r.get("AdditionalActionsBitMask") == 0 for r in fresh)
        if acted:
            return "Defender reported a protective action", "Review the action in Windows Security. IronShield will not quarantine the file again."
        return "Defender reported a threat requiring review", "Open Windows Security for the detection and any remaining actions."
    if result.get("file_state") in {"changed", "missing"}:
        return "The file changed or became unavailable", "Check Windows Security for recent actions. Results cannot describe a replacement file."
    if result.get("file_state") == "unverified":
        return "Current file identity could not be verified", "Earlier scan results cannot establish the state of the current file. Review the retained evidence and Windows Security."
    finding = result.get("ironshield")
    if defender["status"] != "no_matching_detection_reported":
        return "The combined check is incomplete", "Review each result below. If permission is required, use Windows Security or run IronShield as administrator."
    if defender.get("historical_records"):
        return "Existing Defender history needs review", "These records are historical, not a fresh detection or clearance. Review them in Windows Security."
    def elevated(item):
        return item.get("risk_score", 0) >= 25 or any(elevated(child) for child in item.get("children", []))
    if finding and elevated(finding):
        return "IronShield found indicators worth reviewing", "Review IronShield's reasons before opening the file. Defender reported no new matching detection."
    if not finding or finding.get("inspection_status") != "completed":
        return "Some file content could not be inspected", "Review the inspection limits. Neither result establishes that the file is safe."
    coverage = defender.get("path_coverage_after", defender.get("path_coverage_before", {}))
    if coverage.get("status") != "not_excluded":
        return "No new detection reported; coverage not verified", "Effective exclusions could not be verified. Review the coverage details before relying on this check."
    return "No elevated indicators or new Defender detection reported", "Both results are shown below with their limits. Only open files from sources you trust."


def refresh_joint_check(original: dict, policy: PilotPolicy, *, client=None, cancel=None, progress=None) -> dict:
    """Read current history; never start another scan or infer completion from silence."""
    _validate_report(original)
    result = deepcopy(original)
    for key in ("saved_report", "save_error", "refresh_error"):
        result.pop(key, None)
    result["revision"] = original.get("revision", 0) + 1
    result["refreshed_at"] = _now()
    defender = result["defender"]
    deadline = Deadline(cancel or threading.Event(), min(policy.max_scan_seconds, 60))
    notify = progress or (lambda message: None)
    try:
        deadline.check()
        path = validate_target(Path(result["path"]), policy, allow_missing=True)
        notify("Reading current Defender evidence; no new scan requested")
        current = (client or DefenderClient()).snapshot(path, deadline)
        if not _snapshot_valid(current):
            raise ValueError(current.get("detail", "Defender evidence could not be read reliably."))
        known = {r["DetectionID"]: r for r in defender.get("fresh_records", [])}
        history = {r["DetectionID"]: r for r in defender.get("historical_records", [])}
        baseline = {r["DetectionID"]: r for r in defender.get("baseline_records", [])}
        begin, end = _date(result["started_at"]), _date(result["finished_at"])
        observed = _date(_now())
        for record in current["records"]:
            if not matches_target(record, path):
                continue
            key = record["DetectionID"]
            changed_at = _date(record.get("LastThreatStatusChangeTime"))
            initial_at = _date(record.get("InitialDetectionTime"))
            timestamp_valid = changed_at is not None and changed_at <= observed
            previous = known.get(key)
            # Known detection IDs can gain later action updates, never regress to older evidence.
            if previous:
                previous_time = _date(previous.get("LastThreatStatusChangeTime"))
                if timestamp_valid and (previous_time is None or changed_at >= previous_time):
                    known[key] = record
                continue
            in_window = bool(begin and end and (
                (changed_at and begin <= changed_at <= end) or
                (key not in baseline and initial_at and begin <= initial_at <= end)))
            if ("baseline_records" in defender and key and timestamp_valid and in_window
                    and baseline.get(key) != record):
                known[key] = record
                history.pop(key, None)
            else:
                history[key] = record
        defender.update(fresh_records=list(known.values()), historical_records=list(history.values()),
                        state_after=current["state"], path_coverage_after=path_coverage(current),
                        records_observed_at=_now())
        present_ids = {r["DetectionID"] for r in current["records"]}
        defender["records_missing_on_refresh"] = sorted(set(known) - present_ids)
        if known:
            defender.update(status="detection_reported", detail="Defender evidence refreshed. Records are correlated by path, identity and the original check's time window; they do not prove which scan caused a detection.")
        elif path_coverage(current)["status"] == "excluded":
            defender.update(status="excluded", detail="Defender currently reports this path excluded; coverage is incomplete.")
        elif defender.get("command_completed") and _active(current):
            defender.update(status="no_matching_detection_reported", detail="The original scan command completed. No new matching detection is visible after refreshing history; this is not a new scan.")
        elif defender.get("command_completed"):
            defender.update(status="unavailable", detail="Current Defender protection could not be confirmed active.")
        # With no completion confirmation, retain the original incomplete scan status.
        notify("Checking whether the original file is still present")
        if not path.exists():
            result["file_state"] = "missing"
        else:
            identity = _identity(path)
            finding = result.get("ironshield") or {}
            same = (list(identity) == result.get("file_identity") and bool(finding.get("sha256"))
                    and sha256_file(path, cancel_event=deadline) == finding["sha256"] and _identity(path) == identity)
            result["file_state"] = "unchanged" if same else ("changed" if result.get("file_identity") else "unverified")
        result["refresh_status"] = "completed"
    except (OSError, ValueError, CheckStopped, ScanCancelled) as exc:
        result["refresh_status"] = "unavailable"
        result["refresh_error"] = str(exc) or "Refresh was cancelled or timed out."
    result["refreshed_at"] = _now()
    result["summary"], result["next_step"] = conclusion(result)
    if result["refresh_status"] != "completed":
        result["summary"] = "Refresh incomplete — earlier evidence retained"
        result["next_step"] = "Current state could not be verified. Review the last known evidence below and Windows Security."
    return result


def _validate_report(result):
    if (not isinstance(result, dict) or result.get("schema") != SCHEMA
            or not re.fullmatch(r"[0-9a-f]{32}", str(result.get("id", "")))
            or type(result.get("revision", 0)) is not int or not 0 <= result.get("revision", 0) <= 1000
            or not isinstance(result.get("defender"), dict)
            or not isinstance(result.get("path"), str)):
        raise ValueError("Unrecognized combined-check report.")


def load_check(root: Path, check_id: str, retention_days: int = 30) -> dict:
    if not re.fullmatch(r"[0-9a-f]{32}", check_id):
        raise ValueError("Invalid combined-check ID.")
    folder = root / "joint-checks"
    original = folder / f"{check_id}.json"
    if original.stat().st_mtime < time.time() - retention_days * 86400:
        raise ValueError("This combined check is outside the evidence retention period.")
    revisions = sorted(folder.glob(f"{check_id}.r[0-9][0-9][0-9][0-9].json"))
    result = json.loads((revisions[-1] if revisions else original).read_text(encoding="utf-8"))
    _validate_report(result)
    if result["id"] != check_id:
        raise ValueError("Combined-check identity mismatch.")
    return result


def save_result(result: dict, root: Path, retention_days: int = 30) -> Path:
    _validate_report(result)
    folder = root / "joint-checks"
    folder.mkdir(parents=True, exist_ok=True)
    revision = result.get("revision", 0)
    path = folder / (result["id"] + (f".r{revision:04d}" if revision else "") + ".json")
    payload = {k: v for k, v in result.items() if k not in {"saved_report", "save_error"}}
    lock = folder / (result["id"] + ".lock")
    # Serialize writers with an OS-owned lock; process exit releases ownership.
    with file_lock(lock):
        if path.exists():
            if json.loads(path.read_text(encoding="utf-8")) != payload:
                raise ValueError("This report revision already exists; reopen the latest result before refreshing.")
        else:
            if revision and load_check(root, result["id"], retention_days).get("revision", 0) != revision - 1:
                raise ValueError("A newer report exists; reopen it before refreshing.")
            safe_write_text(path, json.dumps(payload, indent=2))
        latest = load_check(root, result["id"], retention_days)
        safe_write_text(folder / "latest.json", json.dumps(latest, indent=2))
    cutoff = time.time() - retention_days * 86400
    for old in folder.glob("*.json"):
        base = folder / (old.name[:32] + ".json")
        if (re.fullmatch(r"[0-9a-f]{32}(?:\.r\d{4})?\.json", old.name) and old != path
                and (not base.exists() or base.stat().st_mtime < cutoff)):
            old.unlink()
    return path


def load_latest(root: Path, retention_days: int = 30) -> dict:
    path = root / "joint-checks/latest.json"
    if path.stat().st_mtime < time.time() - retention_days * 86400:
        raise ValueError("The last combined check is outside the evidence retention period.")
    result = json.loads(path.read_text(encoding="utf-8"))
    _validate_report(result)
    return load_check(root, result["id"], retention_days)


def result_text(result: dict) -> str:
    d = result["defender"]
    finding = result.get("ironshield")
    lines = [result["summary"], "", result["next_step"], "", result["path"],
             f"Checked: {result['finished_at']}", f"File state: {result['file_state']}", "", "IRONSHIELD"]
    if result.get("refreshed_at"):
        lines[6:6] = [f"Evidence refreshed: {result['refreshed_at']} | Revision {result.get('revision', 0)}",
                      "Refresh reads history and checks file identity; it does not launch another scan."]
    if result.get("refresh_error"):
        lines[6:6] = ["Refresh failed: " + result["refresh_error"]]
    if finding:
        lines += [f"{finding['verdict']} | Score {finding['risk_score']} | Inspection {finding['inspection_status']}",
                  f"SHA-256: {finding['sha256']}"]
        def reasons(item, depth=0):
            if depth:
                lines.append(f"Archive member: {item['display_path']}")
            lines.extend(f"- {r['label']}: {r['detail']}" for r in item["reasons"])
            lines.extend(f"Inspection limit: {limit}" for limit in item.get("inspection_limits", []))
            for child in item.get("children", []):
                reasons(child, depth + 1)
        reasons(finding)
    else:
        lines.append("Static analysis did not complete.")
    check_state = "completed" if d["command_completed"] else ("completion not confirmed" if d["scan_requested"] else "not requested")
    lines += ["", "MICROSOFT DEFENDER", d["detail"], f"Requested Defender check: {check_state}"]
    coverage = d.get("path_coverage_after", d.get("path_coverage_before", {}))
    labels = {"excluded": "Path excluded", "not_excluded": "Path not excluded", "not_verified": "Coverage not verified"}
    lines += [labels.get(coverage.get("status"), "Coverage not verified") + ": " + coverage.get("detail", "Effective exclusions were not verified."),
              "Evidence last read: " + d.get("records_observed_at", "during the original preflight, if available")]
    if d.get("records_missing_on_refresh"):
        lines.append("Some earlier detections are no longer in current history. Their last known evidence is retained; disappearance does not prove resolution.")
    state = d.get("state_after", d.get("state_before", {}))
    if state:
        real_time = {True: "On", False: "Off"}.get(state.get("RealTimeProtectionEnabled"), "Unknown")
        lines += [f"Mode: {state.get('AMRunningMode', 'Unknown')} | Real-time protection: {real_time}",
                  f"Security intelligence version: {state.get('SignatureVersion', 'Unknown')}"]
        if state.get("RealTimeProtectionEnabled") is False:
            lines.append("Real-time protection was reported OFF. This on-demand check does not turn it on. Review protection settings in Windows Security.")
    actions = {0: "unknown", 1: "detected", 2: "cleaned", 3: "quarantined", 4: "removed", 5: "allowed", 6: "blocked"}
    for heading, key in (("New or updated records during this check", "fresh_records"), ("Historical records — not a fresh scan result", "historical_records")):
        if d.get(key):
            lines += ["", heading]
            for r in d[key]:
                flags = r.get("AdditionalActionsBitMask")
                steps = []
                if isinstance(flags, int):
                    steps = [label for bit, label in ((4, "full scan required"), (8, "restart required"), (16, "manual steps required"), (32768, "offline scan required")) if flags & bit]
                if flags == 0:
                    steps = ["no additional action reported"]
                succeeded = "action succeeded" if r.get("ActionSuccess") is True else "action success not confirmed"
                lines.append(f"Defender result: {actions.get(r.get('ThreatStatusID'), 'unknown/failed action')} — {succeeded}; {', '.join(steps) or 'review outstanding actions in Windows Security'}.")
    lines += ["", d["coverage"], "Defender retains control of remediation. No protection settings were changed."]
    return "\n".join(lines)
