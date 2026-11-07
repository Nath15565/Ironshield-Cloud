from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from ..evidence import CollectionRun, EvidenceItem, normalize_subject, stable_id
from ..providers import ProviderStatus
from ..workspace import WorkspaceStore
from ..correlation import correlate_evidence
from .canonical import canonical_hash, canonical_value
from .models import ChangeDirection, PostureAuditEntry, PostureChange, PostureCollectionResult, PostureSeverity


_SEVERITY_SCORE = {
    PostureSeverity.INFORMATIONAL: 0,
    PostureSeverity.LOW: 15,
    PostureSeverity.MEDIUM: 40,
    PostureSeverity.HIGH: 70,
    PostureSeverity.CRITICAL: 90,
}
_COMPACT_VALUE_LIMIT = 2048


@dataclass(frozen=True)
class PostureProjectionResult:
    run_id: str
    evidence_ids: tuple[str, ...]
    triage_ids: tuple[str, ...]

    @property
    def evidence_count(self) -> int:
        return len(self.evidence_ids)

    @property
    def triage_count(self) -> int:
        return len(self.triage_ids)


class PostureWorkspaceProjector:
    """Projects compact posture references into the shared evidence ledger.

    The posture object store and audit chain remain authoritative. Workspace
    evidence contains enough context to search, correlate, triage, and navigate
    back to the authoritative snapshot/audit identifiers.
    """

    def __init__(self, workspace: WorkspaceStore) -> None:
        self.workspace = workspace

    def project(
        self,
        result: PostureCollectionResult | object,
        *,
        parent_run_id: str | None = None,
    ) -> PostureProjectionResult:
        return project_posture_collection(
            self.workspace,
            result,
            parent_run_id=parent_run_id,
        )


def project_posture_collection(
    workspace: WorkspaceStore,
    result: PostureCollectionResult | object,
    *,
    parent_run_id: str | None = None,
) -> PostureProjectionResult:
    snapshot = _field(result, "snapshot")
    if snapshot is None:
        raise ValueError("A posture collection projection requires a snapshot.")
    snapshot_id = str(_field(snapshot, "snapshot_id", "id", default="")).strip()
    if not snapshot_id:
        raise ValueError("A posture collection projection requires snapshot_id.")
    collected_at = str(_field(snapshot, "collected_at", "timestamp", default=""))
    changes = tuple(_iterable(_field(result, "changes", default=())))
    audit_entries = tuple(_iterable(_field(result, "audit_entries", default=())))
    warnings = tuple(str(value) for value in _iterable(_field(result, "collection_warnings", "errors", default=())) if str(value))
    cancelled = bool(_field(result, "cancelled", default=_field(snapshot, "cancelled", default=False)))
    complete = bool(_field(result, "complete", default=_field(snapshot, "complete", default=not warnings)))
    audit_by_change = {
        str(_field(_field(entry, "change", default=None), "change_id", "id", default="")): entry
        for entry in audit_entries
    }

    run_id = stable_id("run", "posture", snapshot_id)
    provider_statuses = tuple(_provider_status(value, collected_at) for value in _iterable(_field(snapshot, "provider_statuses", default=())))
    severity_counts: dict[str, int] = {}
    for change in changes:
        severity = _enum_value(_field(change, "severity", default=PostureSeverity.INFORMATIONAL))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    run = CollectionRun(
        id=run_id,
        kind="posture",
        status="Cancelled" if cancelled else ("Completed" if complete and not warnings else "Partial"),
        started_at=collected_at,
        finished_at=collected_at,
        summary={
            "snapshot_id": snapshot_id,
            "score": int(_field(snapshot, "score", default=0)),
            "coverage_percent": float(_field(snapshot, "coverage_percent", default=0.0)),
            "setting_count": len(_iterable(_field(snapshot, "settings", default=()))),
            "change_count": len(changes),
            "severity_counts": severity_counts,
            "warning_count": len(warnings),
        },
        provider_statuses=list(provider_statuses),
        metadata={
            "posture_snapshot_id": snapshot_id,
            "authoritative_store": "posture",
            "collection_warnings": list(warnings),
            "parent_run_id": parent_run_id or "",
        },
    )
    workspace.add_run(run)

    evidence_ids: list[str] = []
    triage_ids: list[str] = []
    for change_value in changes:
        change = change_value if isinstance(change_value, PostureChange) else PostureChange.from_dict(_mapping(change_value))
        entry = audit_by_change.get(change.change_id)
        audit_id = str(_field(entry, "audit_id", "entry_id", "id", default=change.change_id))
        evidence = _evidence_from_change(change, run_id, audit_id)
        workspace.add_evidence(evidence, save=False)
        evidence_ids.append(evidence.id)
        if _should_triage(change):
            record = workspace.upsert_triage(
                kind="Posture",
                stable_key=f"posture:{audit_id}",
                title=f"Security posture: {change.name}",
                subject=f"{change.component}: {change.name}",
                risk_score=evidence.risk_score,
                risk_level=evidence.risk_level,
                reason_summary=change.explanation,
                source=change.source,
                evidence_ids=[evidence.id],
            )
            triage_ids.append(record.id)

    changed_ids = {item.id for item in workspace.evidence.values() if item.source_run_id == run_id}
    workspace.links = correlate_evidence(workspace.evidence.values(), changed_ids=changed_ids,
                                         existing_links=workspace.links)
    workspace.save()
    return PostureProjectionResult(run_id, tuple(evidence_ids), tuple(triage_ids))


# Verbose alias for discoverability at application integration sites.
project_collection_to_workspace = project_posture_collection


def _evidence_from_change(change: PostureChange, source_run_id: str, audit_id: str) -> EvidenceItem:
    score = 0 if change.direction is ChangeDirection.IMPROVEMENT else _SEVERITY_SCORE[change.severity]
    risk_level = "Clean" if score == 0 else change.severity.value
    subject = f"{change.component}: {change.name}"
    sensitive_value = change.setting_id.casefold().startswith("defender.exclusions.")
    old_value = _workspace_value(change.old_value, sensitive=sensitive_value)
    new_value = _workspace_value(change.new_value, sensitive=sensitive_value)
    metadata = {
        "authoritative_store": "posture",
        "posture_audit_id": audit_id,
        "snapshot_before_id": change.snapshot_before_id,
        "snapshot_after_id": change.snapshot_after_id,
        "setting_id": change.setting_id,
        "component": change.component,
        "change_type": change.change_type.value,
        "old_state": change.old_state.value,
        "new_state": change.new_state.value,
        "old_value": old_value,
        "new_value": new_value,
        "source": change.source,
        "posture_severity": change.severity.value,
        "change_direction": change.direction.value,
        "recommended_action": change.recommended_action,
        "correlation_id": change.correlation_id,
        "related_change_ids": list(change.related_change_ids),
    }
    if sensitive_value:
        detail = (
            f"{change.change_type.value}: exclusion value retained only in the authoritative posture audit. "
            f"{change.recommended_action}"
        ).strip()
    else:
        detail = (
            f"{change.change_type.value}: {_compact_display(change.old_value)} -> {_compact_display(change.new_value)}. "
            f"{change.recommended_action}"
        ).strip()
    return EvidenceItem(
        id=stable_id("evidence", "posture-change", audit_id),
        type="PostureChange",
        source_run_id=source_run_id,
        title=change.name,
        subject=subject,
        normalized_subject=normalize_subject(change.setting_id),
        risk_score=score,
        risk_level=risk_level,
        reason_codes=[
            f"posture_{change.setting_id.casefold().replace('.', '_')}",
            f"posture_{change.direction.value.casefold().replace(' ', '_')}",
        ],
        reason_summary=change.explanation,
        observed_at=change.detected_at,
        metadata=metadata,
        detail=detail,
        raw_reference={
            "authoritative_store": "posture",
            "posture_audit_id": audit_id,
            "snapshot_before_id": change.snapshot_before_id,
            "snapshot_after_id": change.snapshot_after_id,
        },
    )


def _workspace_value(value: Any, *, sensitive: bool) -> Any:
    if not sensitive:
        return _compact_value(value)
    count = len(value) if isinstance(value, (list, tuple, set, dict)) else (0 if value is None else 1)
    return {
        "redacted": True,
        "value_hash": canonical_hash(value),
        "member_count": count,
        "value_type": type(value).__name__,
    }


def _should_triage(change: PostureChange) -> bool:
    return change.direction is ChangeDirection.DEGRADATION and change.severity in {
        PostureSeverity.HIGH,
        PostureSeverity.CRITICAL,
    }


def _provider_status(value: object, collected_at: str) -> ProviderStatus:
    status = str(_field(value, "status", default="Unknown"))
    normalized = status.casefold().replace("-", " ").replace("_", " ")
    severity = "success" if normalized in {"collected", "complete", "completed", "success"} else "warning"
    if normalized == "failed":
        severity = "error"
    sources = [str(item) for item in _iterable(_field(value, "sources", default=()))]
    return ProviderStatus(
        name=str(_field(value, "monitor_id", "provider", "name", default="Posture monitor")),
        status=status,
        severity=severity,
        detail=str(_field(value, "detail", default="")),
        started_at=collected_at,
        finished_at=str(_field(value, "collected_at", default=collected_at)),
        metadata={"sources": sources, "authoritative_store": "posture"},
    )


def _compact_value(value: object) -> object:
    normalized = canonical_value(value)
    encoded = json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) <= _COMPACT_VALUE_LIMIT:
        return normalized
    return {
        "omitted": True,
        "content_hash": canonical_hash(normalized),
        "serialized_bytes": len(encoded.encode("utf-8")),
    }


def _compact_display(value: object, limit: int = 160) -> str:
    normalized = canonical_value(value)
    if isinstance(normalized, bool):
        text = "Enabled" if normalized else "Disabled"
    elif normalized is None:
        text = "Unknown"
    elif isinstance(normalized, str):
        text = normalized
    else:
        text = json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _field(value: object, *names: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        for name in names:
            if name in value:
                return value[name]
        return default
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return default


def _mapping(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    raise TypeError(f"Expected posture change mapping, got {type(value).__name__}.")


def _iterable(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value]
    try:
        return list(value)  # type: ignore[arg-type]
    except TypeError:
        return [value]


def _enum_value(value: object) -> str:
    return str(value.value if isinstance(value, Enum) else value)
