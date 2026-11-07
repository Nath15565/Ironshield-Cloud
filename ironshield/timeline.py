from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

from .evidence import CollectionRun, EvidenceItem, UserAction
from .identity import source_run_ids


@dataclass(frozen=True)
class TimelineEntry:
    id: str
    timestamp: str
    kind: str
    title: str
    subject: str
    risk_level: str = "Clean"
    risk_score: int = 0
    source_id: str = ""
    detail: str = ""
    case_id: str | None = None
    unknown_time: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "title": self.title,
            "subject": self.subject,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "source_id": self.source_id,
            "detail": self.detail,
            "case_id": self.case_id,
            "unknown_time": self.unknown_time,
        }


def build_timeline(
    runs: Iterable[CollectionRun] = (),
    evidence: Iterable[EvidenceItem] = (),
    actions: Iterable[UserAction] = (),
    evidence_ids: Iterable[str] | None = None,
    run_ids: Iterable[str] | None = None,
    case_id: str | None = None,
) -> list[TimelineEntry]:
    entries: list[TimelineEntry] = []
    evidence_id_set = {str(item) for item in evidence_ids or []}
    run_id_set = {str(item) for item in run_ids or []}
    all_evidence = list(evidence)
    filtered_evidence = [item for item in all_evidence if _include_evidence(item, evidence_id_set, run_id_set, case_id)]
    if evidence_id_set:
        run_id_set.update(value for item in filtered_evidence for value in source_run_ids(item))

    for run in runs:
        if run_id_set and run.id not in run_id_set:
            continue
        if case_id and not (_has_case(run, case_id) or run.id in run_id_set):
            continue
        timestamp = run.finished_at or run.started_at
        entries.append(
            TimelineEntry(
                id=f"run:{run.id}",
                timestamp=timestamp,
                kind="Run",
                title=_run_title(run),
                subject=", ".join(run.roots) or run.kind,
                source_id=run.id,
                detail=_summary_text(run.summary),
                case_id=_case_id(run),
                unknown_time=_timestamp_sort_key(timestamp) is None,
            )
        )
        for status in run.provider_statuses:
            status_timestamp = status.finished_at or status.started_at or timestamp
            entries.append(
                TimelineEntry(
                    id=f"provider:{run.id}:{status.provider}:{status.status}",
                    timestamp=status_timestamp or "",
                    kind="Provider",
                    title=f"{status.provider}: {status.status}",
                    subject=status.detail or status.guidance or status.status,
                    source_id=run.id,
                    detail=status.guidance,
                    case_id=_case_id(run),
                    unknown_time=_timestamp_sort_key(status_timestamp) is None,
                )
            )
    for item in filtered_evidence:
        entries.append(
            TimelineEntry(
                id=f"evidence:{item.id}",
                timestamp=item.observed_at,
                kind=item.type,
                title=item.title,
                subject=item.subject,
                risk_level=item.risk_level,
                risk_score=item.risk_score,
                source_id=item.id,
                detail=item.detail or item.reason_summary,
                case_id=_case_id(item),
                unknown_time=_timestamp_sort_key(item.observed_at) is None,
            )
        )
    for action in actions:
        if evidence_id_set and not _action_targets_evidence(action, evidence_id_set):
            continue
        if case_id and not (_has_case(action, case_id) or _action_targets_evidence(action, {item.id for item in filtered_evidence})):
            continue
        entries.append(
            TimelineEntry(
                id=f"action:{action.id}",
                timestamp=action.timestamp,
                kind="Action",
                title=action.action_type,
                subject=f"{action.target_type}: {action.target_id}",
                source_id=action.id,
                detail=action.note or _action_detail(action),
                case_id=action.case_id,
                unknown_time=_timestamp_sort_key(action.timestamp) is None,
            )
        )
    return sorted(entries, key=lambda entry: (_timeline_sort_key(entry), entry.kind, entry.title))


def project_timeline(
    runs: Iterable[CollectionRun] = (),
    evidence: Iterable[EvidenceItem] = (),
    actions: Iterable[UserAction] = (),
    evidence_ids: Iterable[str] | None = None,
    run_ids: Iterable[str] | None = None,
    case_id: str | None = None,
) -> list[TimelineEntry]:
    return build_timeline(runs, evidence, actions, evidence_ids=evidence_ids, run_ids=run_ids, case_id=case_id)


def _summary_text(summary: dict[str, Any]) -> str:
    if not summary:
        return ""
    pairs = []
    for key in sorted(summary):
        value = summary[key]
        if value is not None:
            pairs.append(f"{key}: {value}")
    return "; ".join(pairs)


def _action_detail(action: UserAction) -> str:
    if action.old_value is None and action.new_value is None:
        return ""
    return f"{action.old_value or ''} -> {action.new_value or ''}".strip()


def _timeline_sort_key(entry: TimelineEntry) -> tuple[int, datetime]:
    parsed = _timestamp_sort_key(entry.timestamp)
    if parsed is None:
        return (1, datetime.max.replace(tzinfo=timezone.utc))
    return (0, parsed)


def _timestamp_sort_key(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _include_evidence(item: EvidenceItem, evidence_ids: set[str], run_ids: set[str], case_id: str | None) -> bool:
    if (
        isinstance(item.metadata, dict)
        and item.metadata.get("timeline_hidden") is True
        and not evidence_ids
        and not run_ids
        and not case_id
    ):
        # The diary run supplies one timeline summary. Its derived detail rows
        # remain searchable and visible in Change Diary without duplicating the
        # native posture/health source evidence in the main timeline.
        return False
    if evidence_ids and item.id not in evidence_ids:
        return False
    if run_ids and not run_ids & source_run_ids(item):
        return False
    if case_id and not _has_case(item, case_id):
        return False
    return True


def _run_title(run: CollectionRun) -> str:
    if run.kind == "guided_check":
        return f"Guided Check {run.status}"
    if run.kind == "security_change_diary":
        return f"Security Change Diary {run.status}"
    return f"{run.kind.replace('_', ' ').title()} {run.status}"


def _action_targets_evidence(action: UserAction, evidence_ids: set[str]) -> bool:
    if action.target_type == "evidence" and action.target_id in evidence_ids:
        return True
    return bool(set(action.evidence_ids) & evidence_ids)


def _has_case(item: object, case_id: str) -> bool:
    case_ids = getattr(item, "case_ids", [])
    if isinstance(case_ids, list) and case_id in {str(value) for value in case_ids}:
        return True
    item_case_id = getattr(item, "case_id", None)
    if item_case_id and str(item_case_id) == case_id:
        return True
    metadata = getattr(item, "metadata", {})
    if isinstance(metadata, dict):
        if str(metadata.get("case_id", "")) == case_id:
            return True
        metadata_case_ids = metadata.get("case_ids", [])
        if isinstance(metadata_case_ids, list) and case_id in {str(value) for value in metadata_case_ids}:
            return True
    return False


def _case_id(item: object) -> str | None:
    case_ids = getattr(item, "case_ids", [])
    if isinstance(case_ids, list) and case_ids:
        return str(case_ids[0])
    item_case_id = getattr(item, "case_id", None)
    if item_case_id:
        return str(item_case_id)
    metadata = getattr(item, "metadata", {})
    if isinstance(metadata, dict):
        if metadata.get("case_id"):
            return str(metadata["case_id"])
        metadata_case_ids = metadata.get("case_ids", [])
        if isinstance(metadata_case_ids, list) and metadata_case_ids:
            return str(metadata_case_ids[0])
    return None
