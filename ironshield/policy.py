from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


POLICY_SCHEMA = "ironshield.policy.v1"
POLICY_MODES = {"local", "audit", "enforce"}


class PolicyError(ValueError):
    """Raised when a managed policy is missing or invalid."""


@dataclass(frozen=True)
class PilotPolicy:
    schema: str = POLICY_SCHEMA
    policy_version: str = "local-default"
    mode: str = "local"
    managed: bool = False
    remediation_enabled: bool = True
    allowlist_changes_enabled: bool = True
    allowed_scan_roots: tuple[str, ...] = ()
    max_scan_seconds: int = 3600
    max_archive_seconds: int = 12
    detailed_evidence_retention_days: int = 30
    finding_metadata_retention_days: int = 90
    redact_sensitive_exports: bool = True
    source_path: str | None = None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def audit_only(self) -> bool:
        return self.mode == "audit" or not self.remediation_enabled

    def permits_scan_path(self, path: Path) -> bool:
        if not self.allowed_scan_roots:
            return True
        candidate = path.expanduser().resolve(strict=False)
        for raw_root in self.allowed_scan_roots:
            root = Path(os.path.expandvars(raw_root)).expanduser().resolve(strict=False)
            try:
                candidate.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "mode": self.mode,
            "managed": self.managed,
            "remediation_enabled": self.remediation_enabled,
            "allowlist_changes_enabled": self.allowlist_changes_enabled,
            "allowed_scan_roots": list(self.allowed_scan_roots),
            "max_scan_seconds": self.max_scan_seconds,
            "max_archive_seconds": self.max_archive_seconds,
            "detailed_evidence_retention_days": self.detailed_evidence_retention_days,
            "finding_metadata_retention_days": self.finding_metadata_retention_days,
            "redact_sensitive_exports": self.redact_sensitive_exports,
            "source_path": self.source_path,
            "warnings": list(self.warnings),
        }


def policy_path() -> Path | None:
    override = os.environ.get("IRONSHIELD_POLICY")
    if override:
        return Path(os.path.expandvars(override)).expanduser()
    program_data = os.environ.get("PROGRAMDATA")
    if program_data:
        candidate = Path(program_data) / "IronShield" / "policy.json"
        if candidate.exists():
            return candidate
    return None


def load_policy(path: Path | None = None) -> PilotPolicy:
    selected = path or policy_path()
    if selected is None:
        return PilotPolicy()
    try:
        payload = json.loads(selected.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Could not load managed policy {selected}: {exc}") from exc
    if not isinstance(payload, dict):
        raise PolicyError("Managed policy must be a JSON object.")
    if payload.get("schema") != POLICY_SCHEMA:
        raise PolicyError(f"Managed policy schema must be {POLICY_SCHEMA}.")
    mode = str(payload.get("mode", "audit")).casefold()
    if mode not in POLICY_MODES:
        raise PolicyError(f"Managed policy mode must be one of: {', '.join(sorted(POLICY_MODES))}.")
    remediation = _bool(payload, "remediation_enabled", False)
    allowlist_changes = _bool(payload, "allowlist_changes_enabled", False)
    if mode == "audit" and (remediation or allowlist_changes):
        raise PolicyError("Audit policy cannot enable remediation or allowlist changes.")
    roots = payload.get("allowed_scan_roots", [])
    if not isinstance(roots, list) or not all(isinstance(item, str) and item.strip() for item in roots):
        raise PolicyError("allowed_scan_roots must be an array of non-empty paths.")
    return PilotPolicy(
        policy_version=str(payload.get("policy_version", "managed-unknown")),
        mode=mode,
        managed=True,
        remediation_enabled=remediation,
        allowlist_changes_enabled=allowlist_changes,
        allowed_scan_roots=tuple(roots),
        max_scan_seconds=_bounded_int(payload, "max_scan_seconds", 3600, 30, 86400),
        max_archive_seconds=_bounded_int(payload, "max_archive_seconds", 12, 1, 300),
        detailed_evidence_retention_days=_bounded_int(payload, "detailed_evidence_retention_days", 30, 1, 365),
        finding_metadata_retention_days=_bounded_int(payload, "finding_metadata_retention_days", 90, 1, 3650),
        redact_sensitive_exports=_bool(payload, "redact_sensitive_exports", True),
        source_path=str(selected.resolve(strict=False)),
    )


def fail_safe_policy(message: str) -> PilotPolicy:
    return PilotPolicy(
        policy_version="invalid-managed-policy",
        mode="audit",
        managed=True,
        remediation_enabled=False,
        allowlist_changes_enabled=False,
        warnings=(message,),
    )


def _bool(payload: dict[str, Any], key: str, default: bool) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise PolicyError(f"{key} must be true or false.")
    return value


def _bounded_int(payload: dict[str, Any], key: str, default: int, minimum: int, maximum: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise PolicyError(f"{key} must be an integer from {minimum} through {maximum}.")
    return value
