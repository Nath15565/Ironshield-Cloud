from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import utc_now_iso


PROVIDER_SEVERITIES = {"info", "success", "warning", "error"}
LIMITED_STATUSES = {"failed", "limited", "partial", "permission_limited", "timeout", "unavailable", "unsupported"}


@dataclass
class ProviderStatus:
    name: str
    status: str
    severity: str = "info"
    detail: str = ""
    started_at: str | None = None
    finished_at: str | None = field(default_factory=utc_now_iso)
    guidance: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def provider(self) -> str:
        return self.name

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "provider": self.name,
            "status": self.status,
            "severity": self.severity,
            "detail": self.detail,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "guidance": self.guidance,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProviderStatus":
        severity = str(data.get("severity", "info"))
        if severity not in PROVIDER_SEVERITIES:
            severity = "info"
        return cls(
            name=str(data.get("name", data.get("provider", ""))),
            status=str(data.get("status", "")),
            severity=severity,
            detail=str(data.get("detail", "")),
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            guidance=str(data.get("guidance", "")),
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


def provider_status(
    name: str,
    status: str,
    detail: str = "",
    severity: str = "info",
    *,
    guidance: str = "",
    metadata: dict[str, Any] | None = None,
) -> ProviderStatus:
    if severity not in PROVIDER_SEVERITIES:
        severity = _severity_for_status(status)
    return ProviderStatus(name=name, status=status, detail=detail, severity=severity, guidance=guidance, metadata=metadata or {})


def provider_collected(name: str, detail: str = "Collected successfully.") -> ProviderStatus:
    return provider_status(name, "Collected", detail, "success")


def provider_partial(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Partial", detail, "warning", guidance=guidance)


def provider_permission_limited(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Permission limited", detail, "warning", guidance=guidance)


def provider_timeout(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Timeout", detail, "warning", guidance=guidance)


def provider_unsupported(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Unsupported", detail, "warning", guidance=guidance)


def provider_unavailable(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Unavailable", detail, "warning", guidance=guidance)


def provider_failed(name: str, detail: str = "", guidance: str = "") -> ProviderStatus:
    return provider_status(name, "Failed", detail, "error", guidance=guidance)


def provider_statuses_from_mapping(values: dict[str, str]) -> list[ProviderStatus]:
    statuses: list[ProviderStatus] = []
    for name, detail in values.items():
        if isinstance(detail, ProviderStatus):
            statuses.append(detail)
            continue
        if isinstance(detail, dict):
            statuses.append(ProviderStatus.from_dict({"name": str(name), **detail}))
            continue
        lowered = str(detail).casefold()
        severity = "warning"
        status = "Limited"
        if "denied" in lowered or "permission" in lowered or "timed out" in lowered or "timeout" in lowered:
            severity = "warning"
            status = "Limited"
        elif "unsupported" in lowered or "unavailable" in lowered or "failed" in lowered or "parse failed" in lowered:
            severity = "warning"
            status = "Limited"
        elif "not collected" in lowered:
            severity = "warning"
            status = "Limited"
        elif "no matching" in lowered or "no events" in lowered:
            severity = "info"
            status = "No data"
        elif "error" in lowered or "could not" in lowered:
            severity = "warning"
            status = "Limited"
        elif lowered.startswith(("collected", "read ")) or lowered == "current snapshot collected":
            severity = "info"
            status = "Collected"
        statuses.append(provider_status(str(name), status, str(detail), severity))
    return statuses


def _severity_for_status(status: str) -> str:
    normalized = status.strip().casefold().replace("-", "_").replace(" ", "_")
    if normalized == "failed":
        return "error"
    if normalized in LIMITED_STATUSES:
        return "warning"
    return "info"


class CollectionItems(list):
    """List-compatible collection with explicit provider coverage."""
    def __init__(self, items=(), statuses=()):
        super().__init__(items)
        self.provider_statuses = list(statuses)


def collection_statuses(items, name):
    explicit = getattr(items, "provider_statuses", None)
    if explicit is not None:
        return explicit or [provider_partial(name, "No collection status was supplied.")]
    return [provider_collected(name, f"Collected {len(items)} item(s).") if items else
            provider_partial(name, "Empty collection without verified provider coverage.")]


def collection_complete(statuses):
    return bool(statuses) and all(item.status.casefold() in {"collected", "no data", "no evidence", "not configured"} for item in statuses)
