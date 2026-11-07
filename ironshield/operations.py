from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from .windows_launch import trusted_executable, launch_options
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .models import utc_now_iso
from .paths import app_data_dir
from .policy import PilotPolicy
from .safe_io import safe_write_text


STATUS_SCHEMA = "ironshield.endpoint-status.v1"
SUPPORT_SCHEMA = "ironshield.support-bundle.v1"
_SENSITIVE = re.compile(r"(?i)(password|passwd|secret|token|credential|authorization)\s*[:=]\s*([^\s;,]+)")


def operational_log_path() -> Path:
    return app_data_dir() / "logs" / "operations.jsonl"


def log_operation(event: str, *, level: str = "info", details: dict[str, Any] | None = None) -> None:
    path = operational_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    _rotate_log(path)
    payload = {
        "timestamp": utc_now_iso(),
        "level": level,
        "event": event,
        "app_version": __version__,
        "details": redact_sensitive(details or {}),
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")


def endpoint_status(policy: PilotPolicy) -> dict[str, Any]:
    root = app_data_dir()
    workspace = root / "workspace.json"
    status: dict[str, Any] = {
        "schema": STATUS_SCHEMA,
        "generated_at": utc_now_iso(),
        "app_version": __version__,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "executable": str(Path(sys.executable).resolve(strict=False)),
        "packaged": bool(getattr(sys, "frozen", False)),
        "policy": policy.to_dict(),
        "storage": {
            "root": str(root),
            "workspace_exists": workspace.exists(),
            "workspace_valid": _valid_json_file(workspace) if workspace.exists() else True,
            "free_bytes": _free_bytes(root),
        },
        "defender": defender_status(),
        "package_signature": executable_signature_status(),
        "healthy": True,
        "errors": list(policy.warnings),
    }
    if policy.managed:
        defender = status["defender"]
        defender_ok = (
            defender.get("status") == "collected"
            and defender.get("AntivirusEnabled") is True
            and defender.get("RealTimeProtectionEnabled") is True
            and str(defender.get("AMRunningMode", "")).casefold() in {"normal", "active"}
        )
        if not defender_ok:
            status["errors"].append("Managed pilot requires Microsoft Defender Antivirus in active real-time mode, but its state could not be verified.")
    signature = status["package_signature"]
    if status["packaged"] and str(signature.get("status", "")).casefold() != "valid":
        status["errors"].append("Packaged IronShield executable does not have a valid Authenticode signature.")
    if status["errors"] or not status["storage"]["workspace_valid"]:
        status["healthy"] = False
    return status


def defender_status() -> dict[str, Any]:
    if os.name != "nt":
        return {"supported": False, "status": "unsupported-platform"}
    script = (
        "$s=Get-MpComputerStatus -ErrorAction Stop; "
        "[PSCustomObject]@{AMRunningMode=$s.AMRunningMode;AntivirusEnabled=$s.AntivirusEnabled;"
        "RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;AntivirusSignatureLastUpdated=$s.AntivirusSignatureLastUpdated} | "
        "ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            [trusted_executable("powershell"), "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False, **launch_options(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"supported": True, "status": "unavailable", "error": str(exc)}
    if result.returncode != 0:
        return {"supported": True, "status": "unavailable", "error": (result.stderr or result.stdout).strip()[:300]}
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"supported": True, "status": "parse-error"}
    return {"supported": True, "status": "collected", **payload}


def executable_signature_status() -> dict[str, Any]:
    executable = Path(sys.executable)
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return {"status": "not-packaged", "path": str(executable)}
    quoted = str(executable).replace("'", "''")
    script = (
        f"$s=Get-AuthenticodeSignature -LiteralPath '{quoted}'; "
        "[PSCustomObject]@{Status=[string]$s.Status;Signer=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null}} | "
        "ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run([trusted_executable("powershell"), "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=10, check=False, **launch_options())
        payload = json.loads(result.stdout) if result.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        payload = {}
    return {"path": str(executable), "status": payload.get("Status", "unavailable"), "signer": payload.get("Signer")}


def export_support_bundle(destination: Path, policy: PilotPolicy) -> Path:
    from .file_safety import validate_output
    validate_output(destination, protected_root=app_data_dir())
    destination.parent.mkdir(parents=True, exist_ok=True)
    status = endpoint_status(policy)
    log_path = operational_log_path()
    manifest = {
        "schema": SUPPORT_SCHEMA,
        "created_at": utc_now_iso(),
        "contents": ["endpoint-status.json", "effective-policy.json"],
        "excludes": ["workspace evidence", "quarantined files", "scan cache", "file contents"],
    }
    log_text: str | None = None
    if log_path.exists():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-1000:]
        sanitized = []
        for line in lines:
            try:
                sanitized.append(json.dumps(redact_sensitive(json.loads(line))))
            except (ValueError, TypeError):
                sanitized.append(json.dumps({"detail": "Unreadable diagnostic record omitted."}))
        log_text = "\n".join(sanitized) + "\n"
        manifest["contents"].append("operations.jsonl")
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("manifest.json", json.dumps(manifest, indent=2))
        bundle.writestr("endpoint-status.json", json.dumps(redact_sensitive(status), indent=2))
        bundle.writestr("effective-policy.json", json.dumps(redact_sensitive(policy.to_dict()), indent=2))
        if log_text is not None:
            bundle.writestr("operations.jsonl", log_text)
    return destination


def prune_old_logs(retention_days: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    removed = 0
    root = operational_log_path().parent
    for path in root.glob("operations-*.jsonl") if root.exists() else ():
        try:
            modified = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
            if modified < cutoff:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def redact_sensitive(value: Any) -> Any:
    from .redaction import redact
    return redact(value)


def _valid_json_file(path: Path) -> bool:
    try:
        json.loads(path.read_text(encoding="utf-8"))
        return True
    except (OSError, json.JSONDecodeError):
        return False


def _free_bytes(path: Path) -> int | None:
    try:
        return os.statvfs(path).f_bavail * os.statvfs(path).f_frsize
    except (AttributeError, OSError):
        try:
            import shutil
            return shutil.disk_usage(path).free
        except OSError:
            return None


def _rotate_log(path: Path, max_bytes: int = 2 * 1024 * 1024) -> None:
    try:
        if path.stat().st_size < max_bytes:
            return
    except OSError:
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path.replace(path.with_name(f"operations-{stamp}.jsonl"))
