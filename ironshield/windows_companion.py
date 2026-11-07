"""Windows-owned evidence and user-requested Defender operations."""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import threading
import uuid

from .locking import file_lock
from .safe_io import safe_write_text
from .policy import PilotPolicy
from .posture.windows_sources import (
    PowerShellJsonSource, SourceStatus, _execute_command, _trusted_powershell_executable,
    _CommandCancelled, _CommandTimedOut,
)
from .windows_companion_sources import EVENT_LABELS

SCHEMA = "ironshield.windows-companion.v1"
SECTIONS = ("defender_activity", "firewall_rules", "scheduled_tasks", "services", "lsa_boot")
NOTES = {
    "defender_activity": "Last 7 days, at most 500 selected events. History may be cleared or delayed. Events do not establish current threat state or which scan caused a detection.",
    "firewall_rules": "Active policy rules visible to this account. An allow rule does not prove internet reachability. Ports, addresses, profiles and competing rules matter.",
    "scheduled_tasks": "Tasks visible to this account, including disabled tasks. Task actions are inspected as text, never executed. A new task is not proof of malware.",
    "services": "Windows service inventory visible to this account, including stopped and disabled services. Service paths are never executed.",
    "lsa_boot": "Current-boot WinInit evidence only. Missing evidence leaves runtime protection unknown, not disabled.",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def date(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else None
    except (ValueError, TypeError):
        return None


def lsa_boot_evidence(result):
    """Only a structured level-4 WinInit event within this boot proves enabled."""
    if not result.collected or not isinstance(result.data, dict):
        return None
    boot, observed = date(result.data.get("BootTime")), date(result.data.get("ObservedAt"))
    if boot is None or observed is None or boot > observed:
        return None
    rows = result.data.get("Rows")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, dict):
            continue
        timestamp = date(row.get("Time"))
        if (row.get("Provider") == "Microsoft-Windows-Wininit" and type(row.get("Id")) is int
                and row["Id"] == 12 and str(row.get("Level")) == "4"
                and timestamp and boot <= timestamp <= observed):
            return {"running": True, "boot_time": result.data["BootTime"], "event": row}
    return None


def collect(*, source=None, cancel=None):
    source = source or PowerShellJsonSource(timeout_seconds=60)
    cancel = cancel or threading.Event()
    report = {"schema": SCHEMA, "id": uuid.uuid4().hex, "collected_at": now(), "sections": {}}
    for key in SECTIONS:
        result = source.query(key, cancel)
        section = {"status": result.status.value, "source": result.source, "detail": result.detail,
                   "note": NOTES[key], "rows": [], "observed_at": now()}
        report["sections"][key] = section
        if not result.collected:
            continue
        data = result.data
        limit = 500 if key == "defender_activity" else 10 if key == "lsa_boot" else 2000
        if (not isinstance(data, dict) or not isinstance(data.get("Rows"), list)
                or not all(isinstance(row, dict) for row in data["Rows"])
                or len(data["Rows"]) > limit
                or (key != "lsa_boot" and type(data.get("Truncated")) is not bool)):
            section.update(status="Malformed", detail="Provider returned an invalid inventory.")
            continue
        section["rows"] = data["Rows"]
        required = {
            "firewall_rules": {"Name", "Enabled", "Direction", "Action", "Profile", "Program", "LocalPort", "RemoteAddress"},
            "scheduled_tasks": {"Name", "Enabled", "Actions", "Triggers"},
            "services": {"Name", "PathName", "StartMode", "State"},
        }.get(key)
        if required and any(not required.issubset(row) or not isinstance(row.get("Name"), str)
                            or not row["Name"] for row in section["rows"]):
            section.update(status="Malformed", rows=[], detail="Required inventory fields are missing.")
            continue
        if data.get("Truncated"):
            section.update(status="Partial", detail="Provider row limit reached; this inventory is incomplete.")
        if key == "defender_activity":
            if any(row.get("Provider") != "Microsoft-Windows-Windows Defender"
                   or type(row.get("Id")) is not int or row["Id"] not in EVENT_LABELS
                   or date(row.get("Time")) is None or not isinstance(row.get("Fields"), dict)
                   for row in section["rows"]):
                section.update(status="Malformed", rows=[], detail="Invalid Defender event source or fields.")
            else:
                section["rows"] = [dict(row, Summary=EVENT_LABELS[row["Id"]]) for row in section["rows"]]
        if key == "lsa_boot":
            if date(data.get("BootTime")) is None or date(data.get("ObservedAt")) is None:
                section.update(status="Malformed", detail="Current boot timestamps are unavailable.")
            evidence = lsa_boot_evidence(result)
            section["runtime"] = "Enabled" if evidence else "Unknown"
            section["boot_time"] = data.get("BootTime")
    return report


def changes(previous, current):
    """Compare only fully collected inventories; never equate first-seen with malicious."""
    result = {}
    for key in ("firewall_rules", "scheduled_tasks", "services"):
        old = (previous or {}).get("sections", {}).get(key, {})
        new = current["sections"][key]
        if old.get("status") != "Collected" or new["status"] != "Collected":
            result[key] = {"status": "Not compared", "detail": "Two complete observations are required."}
            continue
        def index(section):
            rows = section["rows"]
            if any(not isinstance(r.get("Name"), str) or not r["Name"] for r in rows):
                return None
            mapped = {r["Name"]: r for r in rows}
            return mapped if len(mapped) == len(rows) else None
        before, after = index(old), index(new)
        if before is None or after is None:
            result[key] = {"status": "Not compared", "detail": "Missing or duplicate inventory identities."}
            continue
        # Service PID/state and task execution state change routinely; compare configuration only.
        def stable(row):
            return {k: v for k, v in row.items() if k not in {"State", "ProcessId"}}
        result[key] = {"status": "Compared", "previous_observed_at": old.get("observed_at"),
            "added": sorted(after.keys() - before.keys()), "removed": sorted(before.keys() - after.keys()),
            "modified": sorted(k for k in before.keys() & after.keys() if stable(before[k]) != stable(after[k]))}
        result[key]["details"] = [
            {"name": name, "change": kind, "before": before.get(name), "after": after.get(name)}
            for kind in ("added", "removed", "modified") for name in result[key][kind]
        ]
    return result


def save_snapshot(report, root, retention_days=30):
    folder = Path(root) / "windows-companion"
    folder.mkdir(parents=True, exist_ok=True)
    with file_lock(folder / ".lock"):
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        reports = []
        for path in folder.glob("*.json"):
            # Only our UUID-named snapshots belong to this store.
            if len(path.stem) != 32 or any(c not in "0123456789abcdef" for c in path.stem):
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("schema") != SCHEMA or not date(data.get("collected_at")):
                raise ValueError("Invalid Windows companion history; preserved for review.")
            if date(data["collected_at"]) < cutoff:
                path.unlink()
            else:
                reports.append(data)
        previous = max(reports, key=lambda r: r["collected_at"]) if reports else None
        report["changes"] = changes(previous, report)
        report["previous_id"] = previous["id"] if previous else None
        identity = report["id"]
        if len(identity) != 32 or any(c not in "0123456789abcdef" for c in identity):
            raise ValueError("Invalid snapshot identity")
        path = folder / (identity + ".json")
        if path.exists():
            raise ValueError("Snapshot already exists")
        safe_write_text(path, json.dumps(report, indent=2))
        return path


def load_latest(root, retention_days=30):
    folder = Path(root) / "windows-companion"
    if not folder.exists():
        return None
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with file_lock(folder / ".lock"):
        reports = [json.loads(p.read_text(encoding="utf-8")) for p in folder.glob("*.json")
                   if len(p.stem) == 32 and all(c in "0123456789abcdef" for c in p.stem)]
        reports = [r for r in reports if r.get("schema") == SCHEMA and date(r.get("collected_at"))
                   and date(r["collected_at"]) >= cutoff]
        return max(reports, key=lambda r: r["collected_at"]) if reports else None


ACTION_COMMANDS = {
    "quick": "Defender\\Start-MpScan -ScanType QuickScan -ErrorAction Stop",
    "full": "Defender\\Start-MpScan -ScanType FullScan -ErrorAction Stop",
    "update": "Defender\\Update-MpSignature -ErrorAction Stop",
    "offline": "Defender\\Start-MpWDOScan -ErrorAction Stop",
}


def action_block_reason(action, policy, confirm_restart=False):
    if action not in ACTION_COMMANDS:
        return "Unknown Defender operation."
    if policy.audit_only:
        return "Managed policy permits observation only."
    if action != "update" and policy.allowed_scan_roots:
        return "A Windows-wide scan cannot enforce the managed scan-root restrictions."
    if action == "offline" and not confirm_restart:
        return "Offline scanning restarts this computer; explicit restart confirmation is required."
    return None


def run_action(action, policy: PilotPolicy, *, confirm_restart=False, cancel=None, executor=None, platform=None):
    result = {"action": action, "requested_at": now(), "status": "not_started"}
    reason = action_block_reason(action, policy, confirm_restart)
    if reason:
        return dict(result, status="blocked", detail=reason)
    if (platform or os.name) != "nt":
        return dict(result, status="unavailable", detail="Defender operations require Windows.")
    if cancel is not None and cancel.is_set():
        return dict(result, status="cancelled", detail="Stopped before sending a request to Windows.")
    script = "$ErrorActionPreference='Stop'; try { " + ACTION_COMMANDS[action] + "; " + (
        "[Console]::WriteLine('{\"ok\":true}') } catch { [Console]::Error.WriteLine($_.Exception.ToString()); exit 1 }")
    command = (_trusted_powershell_executable(), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
    try:
        output = (executor or _execute_command)(command, min(policy.max_scan_seconds, 3600), cancel)
        if output.returncode or output.stderr.strip():
            return dict(result, status="failed", detail=(output.stderr or output.stdout or "Windows rejected the operation.")[:500])
        if json.loads(output.stdout.strip()) != {"ok": True}:
            raise ValueError("Unrecognized Windows acknowledgement.")
        return dict(result, status="command_returned", finished_at=now(), detail=(
            "Windows returned successfully. Refresh activity for reported results; this is not a clean verdict."
            if action != "offline" else "Offline scan request returned; Windows manages the restart and scan."))
    except (_CommandCancelled, _CommandTimedOut) as exc:
        return dict(result, status="wait_stopped", detail=(
            "Stopped waiting (" + ("cancelled" if isinstance(exc, _CommandCancelled) else "timeout") +
            "). The operation may continue in Windows. Refresh activity to inspect reported results."))
    except (OSError, ValueError) as exc:
        return dict(result, status="unavailable", detail=str(exc)[:500])
