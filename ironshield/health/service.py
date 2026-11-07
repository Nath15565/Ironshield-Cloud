from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from ..posture.models import PostureSnapshot
from ..posture.storage import PostureStorage, PostureStorageError
from .engine import HealthEngine
from .models import HealthAssessment, HealthTrendPoint
from .storage import HealthHistoryStorage


@dataclass(frozen=True)
class HealthReconciliationResult:
    assessment: HealthAssessment
    persisted: bool
    trend: tuple[HealthTrendPoint, ...]
    previous_assessment: HealthAssessment | None = None
    history_assessment: HealthAssessment | None = None


class HealthService:
    """Orchestrate posture, endpoint readiness, workspace, and health history."""

    def __init__(
        self,
        health_storage: HealthHistoryStorage,
        posture_storage: PostureStorage,
        workspace: object,
        *,
        engine: HealthEngine | None = None,
    ) -> None:
        self.health_storage = health_storage
        self.posture_storage = posture_storage
        self.workspace = workspace
        self.engine = engine or HealthEngine()

    def reconcile(
        self,
        *,
        source: str,
        endpoint_readiness: Mapping[str, Any] | None = None,
        now: datetime | None = None,
        persist: bool = True,
        completed_check: bool = False,
    ) -> HealthReconciliationResult:
        posture = self._latest_posture()
        previous = self.health_storage.latest()
        workspace_view = _health_workspace_view(self.workspace)
        defender_events = tuple(
            item
            for item in _workspace_evidence(workspace_view)
            if _is_defender_event(item)
        )
        assessment = self.engine.assess(
            posture_snapshot=posture,
            endpoint_readiness=endpoint_readiness,
            workspace=workspace_view,
            source=source,
            now=now,
            previous=previous,
            defender_events=defender_events,
        )
        if persist and completed_check:
            persisted = self.health_storage.append_completed_check(assessment)
        else:
            persisted = self.health_storage.append(assessment) if persist else False
        trend = self.health_storage.daily_trend(days=30, now=now)
        if not persisted and (
            not trend or trend[-1].assessment_id != assessment.assessment_id
        ):
            # The live assessment can have a new observation time while its
            # source-state hash is identical. History remains deduplicated; the
            # dashboard still renders the fresh assessment independently.
            pass
        history_assessment = assessment
        if (
            not persisted
            and previous is not None
            and previous.source_state_hash == assessment.source_state_hash
        ):
            # Guided Check sessions need a durable reference even when the live
            # observation is intentionally deduplicated from health history.
            history_assessment = previous
        return HealthReconciliationResult(
            assessment,
            persisted,
            trend,
            previous,
            history_assessment,
        )

    def _latest_posture(self) -> PostureSnapshot | None:
        try:
            snapshot = self.posture_storage.latest_snapshot()
        except (OSError, ValueError, PostureStorageError):
            return None
        return snapshot if isinstance(snapshot, PostureSnapshot) else None

def _is_defender_event(item: object) -> bool:
    metadata = getattr(item, "metadata", {})
    source = str(getattr(item, "source", ""))
    item_type = str(getattr(item, "type", ""))
    if isinstance(metadata, Mapping):
        provider = str(metadata.get("provider", metadata.get("source", "")))
        if "defender" in provider.casefold():
            return True
        if metadata.get("protection_control_event"):
            return True
    return "defender" in source.casefold() or item_type == "ProtectionControl"


def _health_workspace_view(workspace: object | None) -> dict[str, object] | None:
    if workspace is None or getattr(workspace, "storage_error", None):
        return None
    runs: dict[str, dict[str, object]] = {}
    for key, item in _container_items(_field(workspace, "runs", {})):
        payload = {
            "id": str(_field(item, "id", key)),
            "kind": str(_field(item, "kind", "")),
            "status": str(_field(item, "status", "")),
            "started_at": str(_field(item, "started_at", "")),
            "finished_at": str(_field(item, "finished_at", "")),
            "summary": _mapping_copy(_field(item, "summary", {})),
            "metadata": _mapping_copy(_field(item, "metadata", {})),
        }
        runs[payload["id"] or str(key)] = payload

    evidence: dict[str, dict[str, object]] = {}
    for key, item in _container_items(_field(workspace, "evidence", {})):
        payload = {
            "id": str(_field(item, "id", key)),
            "type": str(_field(item, "type", "")),
            "source": str(_field(item, "source", "")),
            "observed_at": str(_field(item, "observed_at", "")),
            "metadata": _mapping_copy(_field(item, "metadata", {})),
        }
        evidence[payload["id"] or str(key)] = payload

    display_status = getattr(workspace, "triage_display_status", None)
    triage: dict[str, dict[str, object]] = {}
    for key, item in _container_items(_field(workspace, "triage", {})):
        status = str(_field(item, "status", "New"))
        if callable(display_status):
            try:
                status = str(display_status(item)) or status
            except Exception:
                pass
        payload = {
            "id": str(_field(item, "id", key)),
            "title": str(_field(item, "title", "Evidence requiring review")),
            "risk_level": str(_field(item, "risk_level", "Low")),
            "status": status,
            "evidence_ids": tuple(
                str(value)
                for value in (_field(item, "evidence_ids", ()) or ())
                if str(value)
            ),
            "created_at": str(_field(item, "created_at", "")),
            "source": str(_field(item, "source", "workspace:triage")),
        }
        triage[payload["id"] or str(key)] = payload
    return {"runs": runs, "evidence": evidence, "triage": triage}


def _workspace_evidence(workspace: Mapping[str, object] | None) -> tuple[object, ...]:
    if workspace is None:
        return ()
    evidence = workspace.get("evidence", {})
    if isinstance(evidence, Mapping):
        return tuple(evidence.values())
    return ()


def _container_items(value: object) -> tuple[tuple[object, object], ...]:
    if isinstance(value, Mapping):
        return tuple(value.items())
    try:
        return tuple(enumerate(value))  # type: ignore[arg-type]
    except TypeError:
        return ()


def _field(value: object, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _mapping_copy(value: object) -> dict[str, object]:
    return dict(value) if isinstance(value, Mapping) else {}
