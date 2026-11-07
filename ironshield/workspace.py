from __future__ import annotations

import html
import copy
import json
import re
import shutil
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import __version__
from .correlation import correlate_evidence, related_links
from .evidence import (
    WORKSPACE_SCHEMA,
    CollectionRun,
    EvidenceItem,
    EvidenceLink,
    UserAction,
    evidence_from_behavior,
    evidence_from_download_origin,
    evidence_from_network,
    evidence_from_process,
    evidence_from_provider_status,
    evidence_from_scan_finding,
    evidence_from_startup,
    evidence_from_timeline_event,
    evidence_from_usn_change,
    run_id,
    stable_id,
    user_action,
)
from .models import AuditItem, BehaviorSummary, DetectionReason, ProcessItem, ScanFinding, ScanSummary, utc_now_iso
from .paths import app_data_dir, reports_dir
from .providers import provider_status, provider_statuses_from_mapping, collection_statuses, collection_complete
from .redaction import redact
from .file_safety import validate_output
from .safe_io import safe_write_text
from .locking import file_lock
from .workspace_merge import merge
from .identity import event_record_key, source_run_ids
from .search import SearchResult, search_workspace
from .timeline import TimelineEntry, build_timeline
from .usn_journal import UsnChangeRecord, UsnJournalCheckpoint, UsnJournalDelta, normalize_volume
from .utils import sha256_file


TRIAGE_STATUSES = (
    "New",
    "Reviewing",
    "Benign",
    "Suspicious",
    "Allowed",
    "Ignored",
    "Quarantined",
    "Resolved",
    "Needs Expert Review",
    "Needs Follow-up",
)
EVENT_REVIEW_STATUSES = ("Reviewed", "Benign", "Suspicious", "Needs Follow-up")
CASE_STATUSES = ("Open", "Reviewing", "Closed")
CASE_SEVERITIES = ("Low", "Medium", "High")


@dataclass
class AllowlistEntry:
    kind: str
    value: str
    note: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "value": self.value, "note": self.note, "created_at": self.created_at}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AllowlistEntry":
        return cls(
            kind=str(data.get("kind", "")),
            value=str(data.get("value", "")),
            note=str(data.get("note", "")),
            created_at=str(data.get("created_at", utc_now_iso())),
        )


@dataclass
class TriageRecord:
    id: str
    kind: str
    title: str
    subject: str
    risk_score: int
    risk_level: str
    status: str = "New"
    notes: str = ""
    reason_summary: str = ""
    sha256: str | None = None
    source: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    status_history: list[dict[str, str]] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "status": self.status,
            "notes": self.notes,
            "reason_summary": self.reason_summary,
            "sha256": self.sha256,
            "source": self.source,
            "evidence_ids": self.evidence_ids,
            "status_history": self.status_history,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TriageRecord":
        return cls(
            id=str(data.get("id", uuid4().hex)),
            kind=str(data.get("kind", "")),
            title=str(data.get("title", "")),
            subject=str(data.get("subject", "")),
            risk_score=int(data.get("risk_score", 0)),
            risk_level=str(data.get("risk_level", "Clean")),
            status=str(data.get("status", "New")),
            notes=str(data.get("notes", "")),
            reason_summary=str(data.get("reason_summary", "")),
            sha256=data.get("sha256"),
            source=str(data.get("source", "")),
            evidence_ids=[str(item) for item in data.get("evidence_ids", [])],
            status_history=[dict(item) for item in data.get("status_history", [])],
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


@dataclass
class EventReview:
    fingerprint: str
    status: str
    notes: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "status": self.status,
            "notes": self.notes,
            "evidence_ids": list(self.evidence_ids),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EventReview":
        status = str(data.get("status", "Reviewed"))
        if status not in EVENT_REVIEW_STATUSES:
            status = "Reviewed"
        return cls(
            fingerprint=str(data.get("fingerprint", "")),
            status=status,
            notes=str(data.get("notes", "")),
            evidence_ids=[str(item) for item in data.get("evidence_ids", [])],
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


@dataclass
class CaseRecord:
    id: str
    title: str
    status: str = "Open"
    severity: str = "Medium"
    notes: str = ""
    triage_ids: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    timeline_bookmarks: list[str] = field(default_factory=list)
    export_history: list[dict[str, str]] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "severity": self.severity,
            "notes": self.notes,
            "triage_ids": self.triage_ids,
            "evidence_ids": self.evidence_ids,
            "timeline_bookmarks": self.timeline_bookmarks,
            "export_history": self.export_history,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CaseRecord":
        return cls(
            id=str(data.get("id", uuid4().hex)),
            title=str(data.get("title", "Untitled Case")),
            status=str(data.get("status", "Open")),
            severity=str(data.get("severity", "Medium")),
            notes=str(data.get("notes", "")),
            triage_ids=[str(item) for item in data.get("triage_ids", [])],
            evidence_ids=[str(item) for item in data.get("evidence_ids", [])],
            timeline_bookmarks=[str(item) for item in data.get("timeline_bookmarks", [])],
            export_history=[dict(item) for item in data.get("export_history", [])],
            created_at=str(data.get("created_at", utc_now_iso())),
            updated_at=str(data.get("updated_at", utc_now_iso())),
        )


@dataclass
class BaselineSnapshot:
    id: str
    name: str
    startup_subjects: list[str] = field(default_factory=list)
    process_subjects: list[str] = field(default_factory=list)
    network_subjects: list[str] = field(default_factory=list)
    source_run_id: str | None = None
    diff_history: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "startup_subjects": self.startup_subjects,
            "process_subjects": self.process_subjects,
            "network_subjects": self.network_subjects,
            "source_run_id": self.source_run_id,
            "diff_history": self.diff_history,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BaselineSnapshot":
        return cls(
            id=str(data.get("id", uuid4().hex)),
            name=str(data.get("name", "Baseline")),
            startup_subjects=[str(item) for item in data.get("startup_subjects", [])],
            process_subjects=[str(item) for item in data.get("process_subjects", [])],
            network_subjects=[str(item) for item in data.get("network_subjects", [])],
            source_run_id=data.get("source_run_id"),
            diff_history=[dict(item) for item in data.get("diff_history", [])],
            created_at=str(data.get("created_at", utc_now_iso())),
        )


@dataclass
class BaselineDiff:
    baseline_id: str
    baseline_name: str
    new_startup: list[str] = field(default_factory=list)
    removed_startup: list[str] = field(default_factory=list)
    new_processes: list[str] = field(default_factory=list)
    removed_processes: list[str] = field(default_factory=list)
    new_network: list[str] = field(default_factory=list)
    removed_network: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=utc_now_iso)

    @property
    def change_count(self) -> int:
        return sum(
            len(items)
            for items in (
                self.new_startup,
                self.removed_startup,
                self.new_processes,
                self.removed_processes,
                self.new_network,
                self.removed_network,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "baseline_name": self.baseline_name,
            "generated_at": self.generated_at,
            "change_count": self.change_count,
            "new_startup": self.new_startup,
            "removed_startup": self.removed_startup,
            "new_processes": self.new_processes,
            "removed_processes": self.removed_processes,
            "new_network": self.new_network,
            "removed_network": self.removed_network,
        }


class WorkspaceStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or app_data_dir() / "workspace.json"
        self.schema = WORKSPACE_SCHEMA
        self.allowlist: list[AllowlistEntry] = []
        self.triage: dict[str, TriageRecord] = {}
        self.event_reviews: dict[str, EventReview] = {}
        self.cases: dict[str, CaseRecord] = {}
        self.baselines: dict[str, BaselineSnapshot] = {}
        self.usn_checkpoints: dict[str, UsnJournalCheckpoint] = {}
        self.runs: dict[str, CollectionRun] = {}
        self.evidence: dict[str, EvidenceItem] = {}
        self.links: list[EvidenceLink] = []
        self.actions: list[UserAction] = []
        self.saved_filters: list[dict[str, Any]] = []
        self.storage_error = None
        self._saved_once = False
        self._baseline = {}
        self.load()

    def _read_payload(self):
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or (payload.get("schema") != WORKSPACE_SCHEMA and payload.get("version") != 1):
            raise ValueError("Unrecognized workspace format.")
        for key in ("runs", "evidence", "links", "allowlist", "triage", "event_reviews", "cases", "baselines", "usn_checkpoints", "actions", "saved_filters"):
            values = payload.get(key, [])
            if not isinstance(values, list) or any(not isinstance(item, dict) for item in values):
                raise ValueError("Invalid workspace records: " + key)
        if payload.get("schema") == WORKSPACE_SCHEMA:
            probe = object.__new__(WorkspaceStore)
            probe._load_v2(payload)
        return payload

    def _preserve_error(self, exc):
        self.storage_error = "Saved evidence could not be read; writes are blocked to preserve it. " + str(exc)
        if self.path.is_file():
            backup = self.path.with_name(self.path.name + ".recovery-" + uuid4().hex + ".bak")
            try:
                shutil.copy2(self.path, backup)
            except OSError:
                pass  # The original remains untouched even if a backup cannot be written.

    def load(self) -> None:
        try:
            with file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
                self._load_locked()
        except (OSError, ValueError) as exc:
            self._preserve_error(exc)

    def _load_locked(self) -> None:
        try:
            payload = self._read_payload()
            self._saved_once = True
            if payload.get("schema") == WORKSPACE_SCHEMA:
                self._load_v2(payload)
            else:
                self._backup_legacy_workspace()
                self._load_v1(payload)
            self._baseline = copy.deepcopy(self._payload())
            self.storage_error = None
        except FileNotFoundError:
            if self._baseline:
                self._preserve_error("The saved workspace disappeared.")
            else:
                self._baseline = copy.deepcopy(self._payload())
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            self._preserve_error(exc)

    def _load_v1(self, payload: dict[str, Any]) -> None:
        self.allowlist = [AllowlistEntry.from_dict(item) for item in payload.get("allowlist", [])]
        self.triage = {item.id: item for item in (TriageRecord.from_dict(raw) for raw in payload.get("triage", []))}
        self.event_reviews = {}
        self.cases = {item.id: item for item in (CaseRecord.from_dict(raw) for raw in payload.get("cases", []))}
        self.baselines = {item.id: item for item in (BaselineSnapshot.from_dict(raw) for raw in payload.get("baselines", []))}
        self.usn_checkpoints = {}

    def _load_v2(self, payload: dict[str, Any]) -> None:
        self._event_identity_index = None
        self.allowlist = [AllowlistEntry.from_dict(item) for item in payload.get("allowlist", [])]
        self.triage = {item.id: item for item in (TriageRecord.from_dict(raw) for raw in payload.get("triage", []))}
        self.event_reviews = {
            item.fingerprint: item
            for item in (EventReview.from_dict(raw) for raw in payload.get("event_reviews", []))
            if item.fingerprint
        }
        self.cases = {item.id: item for item in (CaseRecord.from_dict(raw) for raw in payload.get("cases", []))}
        self.baselines = {item.id: item for item in (BaselineSnapshot.from_dict(raw) for raw in payload.get("baselines", []))}
        self.usn_checkpoints = {
            item.volume.casefold(): item
            for item in (
                UsnJournalCheckpoint.from_dict(raw)
                for raw in payload.get("usn_checkpoints", [])
                if isinstance(raw, dict)
            )
            if item.volume
        }
        self.runs = {item.id: item for item in (CollectionRun.from_dict(raw) for raw in payload.get("runs", []))}
        self.evidence = {item.id: item for item in (EvidenceItem.from_dict(raw) for raw in payload.get("evidence", []))}
        self.links = [EvidenceLink.from_dict(item) for item in payload.get("links", [])]
        self.actions = [UserAction.from_dict(item) for item in payload.get("actions", [])]
        self.saved_filters = [dict(item) for item in payload.get("saved_filters", [])]

    def _payload(self):
        return {
            "schema": WORKSPACE_SCHEMA,
            "app_version": __version__,
            "updated_at": utc_now_iso(),
            "runs": [run.to_dict() for run in self.runs.values()],
            "evidence": [item.to_dict() for item in self.evidence.values()],
            "links": [link.to_dict() for link in self.links],
            "allowlist": [entry.to_dict() for entry in self.allowlist],
            "triage": [record.to_dict() for record in self.triage.values()],
            "event_reviews": [review.to_dict() for review in self.event_reviews.values()],
            "cases": [case.to_dict() for case in self.cases.values()],
            "baselines": [baseline.to_dict() for baseline in self.baselines.values()],
            "usn_checkpoints": [checkpoint.to_dict() for checkpoint in self.usn_checkpoints.values()],
            "actions": [action.to_dict() for action in self.actions],
            "saved_filters": self.saved_filters,
        }

    def save(self) -> None:
        if self.storage_error:
            raise OSError(self.storage_error)
        with file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
            local = self._payload()
            if self._saved_once and not self.path.exists():
                self._preserve_error("Saved history disappeared; reload or recover it before writing.")
                raise OSError(self.storage_error)
            try:
                current = self._read_payload() if self.path.exists() else self._baseline
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                self._preserve_error(exc)
                raise OSError(self.storage_error) from exc
            # Version-one migration has already preserved a backup.
            if current.get("version") == 1:
                current = self._baseline
            payload = merge(self._baseline, local, current)
            safe_write_text(self.path, json.dumps(payload, indent=2))
            self._saved_once = True
            # Keep existing object references alive for callers holding cases/runs.
            previous = {key: value for key, value in self.__dict__.items() if isinstance(value, dict) and key != "_baseline"}
            self._load_v2(payload)
            for key, old in previous.items():
                fresh = getattr(self, key, None)
                if isinstance(fresh, dict):
                    for identity, item in list(fresh.items()):
                        if identity in old and hasattr(item, "__dict__"):
                            old[identity].__dict__.update(item.__dict__)
                            fresh[identity] = old[identity]
            self._baseline = copy.deepcopy(payload)

    def apply_retention(self, detailed_days: int, metadata_days: int) -> dict[str, int]:
        """Redact old detail and remove expired unlinked evidence under managed policy."""
        now = datetime.now(timezone.utc)
        detail_cutoff = now - timedelta(days=detailed_days)
        metadata_cutoff = now - timedelta(days=metadata_days)
        protected_ids = {evidence_id for case in self.cases.values() for evidence_id in case.evidence_ids}
        protected_ids.update(evidence_id for record in self.triage.values() for evidence_id in record.evidence_ids)
        protected_ids.update(evidence_id for review in self.event_reviews.values() for evidence_id in review.evidence_ids)
        redacted = 0
        removed = 0
        for evidence_id, item in list(self.evidence.items()):
            observed = _parse_timestamp(item.observed_at)
            if observed is None:
                continue
            if observed < detail_cutoff and (item.detail or item.raw_reference):
                item.detail = "[REDACTED BY RETENTION POLICY]"
                item.raw_reference = {}
                item.metadata = _redact_detailed_metadata(item.metadata)
                redacted += 1
            if observed < metadata_cutoff and evidence_id not in protected_ids:
                del self.evidence[evidence_id]
                removed += 1
        if removed:
            remaining = set(self.evidence)
            self.links = [
                link for link in self.links
                if link.source_evidence_id in remaining and link.target_evidence_id in remaining
            ]
            referenced_runs = {value for item in self.evidence.values() for value in source_run_ids(item)}
            self.runs = {
                run_id_value: run for run_id_value, run in self.runs.items()
                if run_id_value in referenced_runs or (_parse_timestamp(run.finished_at) or now) >= metadata_cutoff
            }
        if redacted or removed:
            self.save()
        return {"redacted": redacted, "removed": removed}

    def _backup_legacy_workspace(self) -> None:
        if not self.path.exists():
            return
        backup = self.path.with_suffix(self.path.suffix + ".v1.bak")
        if backup.exists():
            return
        try:
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.path, backup)
        except OSError:
            return

    def add_run(self, run: CollectionRun) -> CollectionRun:
        self.runs[run.id] = run
        for status in run.provider_statuses:
            self.add_evidence(evidence_from_provider_status(status, run.id), save=False)
        return run

    def start_guided_check_session(self, started_at: str | None = None) -> CollectionRun:
        """Create the durable parent record for one user-started Guided Check."""

        observed = started_at or utc_now_iso()
        session_id = stable_id("run", "guided-check", observed, uuid4().hex)
        run = CollectionRun(
            id=session_id,
            kind="guided_check",
            status="Running",
            started_at=observed,
            finished_at="",
            summary={
                "settled_step_count": 0,
                "expected_step_count": 6,
                "settled_collector_count": 0,
                "expected_collector_count": 5,
                "failed_step_count": 0,
                "limited_step_count": 0,
                "collection_settled": False,
                "trustworthy_health_baseline": False,
            },
            metadata={
                "schema": "ironshield.guided-check.v1",
                "session_id": session_id,
                "steps": {},
                "child_run_ids": [],
                "domain_comparability": {},
                "health_assessment_id": "",
                "live_health_assessment_id": "",
                "previous_health_assessment_id": "",
                "posture_snapshot_id": "",
                "machine_id_hash": "",
            },
        )
        self.add_run(run)
        self.save()
        return run

    def record_guided_check_step(
        self,
        session_id: str,
        step: str,
        *,
        status: str,
        detail: str,
        observed_at: str | None = None,
        child_run_ids: list[str] | tuple[str, ...] = (),
        provider_outcomes: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        comparable: bool,
        fresh: bool,
        failed: bool = False,
        stale: bool = False,
        permission_limited: bool = False,
        limitations: list[str] | tuple[str, ...] = (),
        references: dict[str, Any] | None = None,
    ) -> CollectionRun | None:
        session = self.runs.get(session_id)
        if session is None or session.kind != "guided_check":
            return None
        metadata = session.metadata
        steps = metadata.setdefault("steps", {})
        if not isinstance(steps, dict):
            steps = {}
            metadata["steps"] = steps
        normalized_step = str(step).strip().casefold().replace(" ", "_")
        steps[normalized_step] = {
            "status": str(status),
            "detail": str(detail),
            "observed_at": observed_at or utc_now_iso(),
            "child_run_ids": sorted({str(item) for item in child_run_ids if str(item)}),
            "provider_outcomes": [dict(item) for item in provider_outcomes],
            "comparable": bool(comparable),
            "fresh": bool(fresh),
            "failed": bool(failed),
            "stale": bool(stale),
            "permission_limited": bool(permission_limited),
            "limitations": [str(item) for item in limitations if str(item)],
            "references": dict(references or {}),
        }
        all_child_ids = {
            str(item)
            for item in metadata.get("child_run_ids", [])
            if str(item)
        }
        all_child_ids.update(str(item) for item in child_run_ids if str(item))
        metadata["child_run_ids"] = sorted(all_child_ids)
        comparability = metadata.setdefault("domain_comparability", {})
        if not isinstance(comparability, dict):
            comparability = {}
            metadata["domain_comparability"] = comparability
        comparability[normalized_step] = bool(comparable)
        collector_steps = {"scan", "startup", "process", "behavior", "posture"}
        settled_collectors = collector_steps.intersection(steps)
        session.summary.update(
            {
                "settled_step_count": len(steps),
                "settled_collector_count": len(settled_collectors),
                "collection_settled": settled_collectors == collector_steps,
                "failed_step_count": sum(bool(item.get("failed")) for item in steps.values() if isinstance(item, dict)),
                "limited_step_count": sum(
                    not bool(item.get("comparable")) for item in steps.values() if isinstance(item, dict)
                ),
            }
        )
        self.save()
        return session

    def finalize_guided_check_session(
        self,
        session_id: str,
        *,
        status: str,
        health_assessment_id: str = "",
        live_health_assessment_id: str = "",
        previous_health_assessment_id: str = "",
        diary_run_id: str = "",
        detail: str = "",
        finished_at: str | None = None,
    ) -> CollectionRun | None:
        session = self.runs.get(session_id)
        if session is None or session.kind != "guided_check":
            return None
        session.status = str(status)
        session.finished_at = finished_at or utc_now_iso()
        session.metadata["health_assessment_id"] = str(health_assessment_id)
        session.metadata["live_health_assessment_id"] = str(live_health_assessment_id)
        session.metadata["previous_health_assessment_id"] = str(previous_health_assessment_id)
        session.metadata["change_diary_run_id"] = str(diary_run_id)
        linked_child_ids = {
            run.id
            for run in self.runs.values()
            if run.id != session_id
            and isinstance(run.metadata, dict)
            and str(run.metadata.get("parent_run_id", "")) == session_id
        }
        linked_child_ids.update(
            str(item)
            for item in session.metadata.get("child_run_ids", ())
            if str(item)
        )
        session.metadata["child_run_ids"] = sorted(linked_child_ids)
        if detail:
            session.metadata["completion_detail"] = str(detail)
        steps = session.metadata.get("steps", {})
        health_step = steps.get("health", {}) if isinstance(steps, dict) else {}
        collector_steps = {"scan", "startup", "process", "behavior", "posture"}
        collection_settled = bool(
            isinstance(steps, dict) and collector_steps.issubset(steps)
        )
        trustworthy_health = bool(
            collection_settled
            and isinstance(health_step, dict)
            and health_step.get("comparable")
            and health_step.get("fresh")
            and not health_step.get("failed")
            and health_assessment_id
            and status in {"Completed", "Partial"}
        )
        session.summary["health_reconciled"] = bool(health_assessment_id or live_health_assessment_id)
        session.summary["diary_generated"] = bool(diary_run_id)
        session.summary["child_run_count"] = len(linked_child_ids)
        session.summary["collection_settled"] = collection_settled
        session.summary["trustworthy_health_baseline"] = trustworthy_health
        session.metadata["completed_check"] = bool(status in {"Completed", "Partial"})
        self.save()
        return session

    def child_runs(self, parent_run_id: str, kind: str | None = None) -> list[CollectionRun]:
        values = [
            run
            for run in self.runs.values()
            if isinstance(run.metadata, dict)
            and str(run.metadata.get("parent_run_id", "")) == str(parent_run_id)
            and (kind is None or run.kind == kind)
        ]
        return sorted(values, key=lambda run: run.finished_at or run.started_at)

    def add_evidence(self, item: EvidenceItem, save: bool = True) -> EvidenceItem:
        identity = item.metadata.get("event_identity") if item.type == "Timeline" else None
        if identity:
            if getattr(self, "_event_identity_index", None) is None:
                self._event_identity_index = {}
                for old in self.evidence.values():
                    if old.type == "Timeline":
                        key = event_record_key(str(old.metadata.get("provider", "")),
                            old.metadata.get("event_id"), old.observed_at, old.metadata)
                        if key:
                            self._event_identity_index.setdefault(key, old.id)
            old = self.evidence.get(self._event_identity_index.get(identity, item.id))
            if old is not None:
                incoming_runs = source_run_ids(item)
                item.id = old.id  # Keep case links, notes and review references intact.
                item.source_run_id = old.source_run_id or item.source_run_id
                item.case_ids = list(dict.fromkeys([*old.case_ids, *item.case_ids]))
                item.metadata["source_run_ids"] = sorted(source_run_ids(old) | incoming_runs)
                # Re-observing an old event must not restore expired raw details.
                if old.detail == "[REDACTED BY RETENTION POLICY]":
                    item.detail = old.detail
                    item.raw_reference = {}
                    item.metadata = _redact_detailed_metadata(item.metadata)
            self._event_identity_index[identity] = item.id
        self.evidence[item.id] = item
        if save:
            self.refresh_correlations(save=False)
            self.save()
        return item

    def refresh_correlations(self, save: bool = True) -> None:
        self.links = correlate_evidence(self.evidence.values())
        if save:
            self.save()

    def _finish_ingestion(self, source_run_id: str) -> None:
        changed = {item.id for item in self.evidence.values() if source_run_id in source_run_ids(item)}
        if getattr(self, "_ingestion_batch", None) is not None:
            self._ingestion_batch.update(changed)
            return
        self.links = correlate_evidence(self.evidence.values(), changed_ids=changed, existing_links=self.links)
        self.save()

    @contextmanager
    def batch_ingestion(self):
        """Combine related collections in one private-store commit."""
        if getattr(self, "_ingestion_batch", None) is not None:
            raise RuntimeError("Nested ingestion batches are not supported")
        self._ingestion_batch = set()
        try:
            yield
            self.links = correlate_evidence(self.evidence.values(), changed_ids=self._ingestion_batch,
                                            existing_links=self.links)
            self.save()
        finally:
            self._ingestion_batch = None

    def timeline_entries(self, case_id: str | None = None) -> list[TimelineEntry]:
        evidence_ids: set[str] | None = None
        if case_id:
            case = self.cases.get(case_id)
            if case is None:
                return []
            evidence_ids = set(case.evidence_ids)
            for record_id in case.triage_ids:
                record = self.triage.get(record_id)
                if record:
                    evidence_ids.update(record.evidence_ids)
        return build_timeline(self.runs.values(), self.evidence.values(), self.actions, evidence_ids=evidence_ids)

    def related_evidence(self, evidence_id: str) -> list[EvidenceLink]:
        return related_links(evidence_id, self.links)

    def search(self, query: str, limit: int = 100) -> list[SearchResult]:
        return search_workspace(query, self.evidence.values(), self.triage.values(), self.cases.values(), self.actions, limit=limit)

    def event_review_for_evidence(self, evidence_or_id: EvidenceItem | str | None) -> EventReview | None:
        evidence = self.evidence.get(evidence_or_id) if isinstance(evidence_or_id, str) else evidence_or_id
        fingerprint = event_fingerprint_from_evidence(evidence)
        if not fingerprint:
            return None
        review = self.event_reviews.get(fingerprint)
        if review is None and evidence is not None:
            # A legacy fingerprint is only inherited through an explicit evidence
            # reference, never by an ambiguous display string.
            review = next((value for value in self.event_reviews.values() if evidence.id in value.evidence_ids), None)
        return review

    def event_review_status_for_evidence(self, evidence_or_id: EvidenceItem | str | None) -> str:
        review = self.event_review_for_evidence(evidence_or_id)
        return review.status if review else "New"

    def triage_display_status(self, record: TriageRecord) -> str:
        if record.kind in {"Timeline", "Protection"}:
            for evidence_id in record.evidence_ids:
                review = self.event_review_for_evidence(evidence_id)
                if review:
                    return review.status
        return record.status

    def set_event_review_status(
        self,
        fingerprint: str,
        status: str,
        evidence_id: str | None = None,
        notes: str | None = None,
    ) -> EventReview:
        if status not in EVENT_REVIEW_STATUSES:
            raise ValueError(f"Unsupported event review status: {status}")
        if not fingerprint and evidence_id:
            fingerprint = event_fingerprint_from_evidence(self.evidence.get(evidence_id))
        if not fingerprint:
            raise ValueError("Event review requires an event fingerprint.")
        now = utc_now_iso()
        review = self.event_reviews.get(fingerprint)
        old_status = review.status if review else ""
        if review is None:
            review = EventReview(fingerprint=fingerprint, status=status, created_at=now, updated_at=now)
            self.event_reviews[fingerprint] = review
        else:
            review.status = status
            review.updated_at = now
        if notes is not None:
            review.notes = notes
        if evidence_id and evidence_id not in review.evidence_ids:
            review.evidence_ids.append(evidence_id)
        if old_status != status:
            self._record_action("event_review_status", "EventReview", fingerprint, old_status, status)
        self.save()
        return review

    def _record_action(
        self,
        action_type: str,
        target_type: str,
        target_id: str,
        old_value: str | None = None,
        new_value: str | None = None,
        note: str = "",
    ) -> None:
        self.actions.append(user_action(action_type, target_type, target_id, old_value, new_value, note))

    def add_allowlist_entry(self, kind: str, value: str, note: str = "") -> AllowlistEntry:
        normalized = _normalize_allowlist_value(kind, value)
        for entry in self.allowlist:
            if entry.kind == kind and _normalize_allowlist_value(entry.kind, entry.value) == normalized:
                return entry
        entry = AllowlistEntry(kind=kind, value=value, note=note)
        self.allowlist.append(entry)
        self._record_action("allowlist_add", "AllowlistEntry", f"{kind}:{normalized}", new_value=value, note=note)
        self.save()
        return entry

    def is_allowed_finding(self, finding: ScanFinding) -> bool:
        return self._allowed("hash", finding.sha256) or self._allowed("path", finding.path)

    def _allowed(self, kind: str, value: str | None) -> bool:
        if not value:
            return False
        normalized = _normalize_allowlist_value(kind, value)
        return any(entry.kind == kind and _normalize_allowlist_value(entry.kind, entry.value) == normalized for entry in self.allowlist)

    def ingest_scan(
        self,
        summary: ScanSummary,
        *,
        scan_scope: str = "unspecified",
        parent_run_id: str | None = None,
    ) -> list[TriageRecord]:
        flattened_findings = _flatten_findings(summary.findings)
        coverage = summary.inspection_counts
        complete = summary.coverage_complete
        origin_count = sum(1 for finding in flattened_findings if finding.download_origin is not None)
        run = CollectionRun(
            id=run_id("scan", summary.started_at, *summary.roots),
            kind="scan",
            status="Cancelled" if summary.cancelled else ("Completed" if complete else "Limited"),
            roots=summary.roots,
            started_at=summary.started_at,
            finished_at=summary.finished_at,
            summary={
                "scanned_count": summary.scanned_count,
                "cached_count": summary.cached_count,
                "total_count": summary.total_count,
                "suspicious_count": summary.suspicious_count,
                "cancelled": summary.cancelled,
                "cancel_reason": summary.cancel_reason,
                "download_origin_count": origin_count,
                "coverage": coverage,
            },
            provider_statuses=[
                provider_status(
                    "file_scanner",
                    "Cancelled" if summary.cancelled else ("Collected" if complete else "Partial"),
                    summary.cancel_reason or f"Scanned {summary.scanned_count} file(s); reused {summary.cached_count} cached result(s). Coverage: {coverage}.",
                    "success" if complete else "warning",
                ),
                provider_status(
                    "download_origin",
                    "Collected" if origin_count else "No evidence",
                    (
                        f"Normalized {origin_count} Zone.Identifier or inherited archive-origin chain(s)."
                        if origin_count
                        else "No readable Zone.Identifier metadata was found in this scan."
                    ),
                    "success",
                    guidance="Download origin is provenance context, not a malware verdict or downloader attribution.",
                ),
            ],
            metadata={
                "scan_scope": str(scan_scope).strip().casefold()
                or "unspecified",
                "health_freshness_eligible": (
                    complete
                    and str(scan_scope).strip().casefold()
                    in {"guided_check", "downloads", "folder", "usb"}
                ),
                "parent_run_id": parent_run_id or "",
            },
        )
        self.add_run(run)
        records = []
        for finding in flattened_findings:
            evidence = self.add_evidence(evidence_from_scan_finding(finding, run.id), save=False)
            origin_evidence = None
            if finding.download_origin is not None:
                origin_evidence = self.add_evidence(
                    evidence_from_download_origin(finding.download_origin, run.id),
                    save=False,
                )
            if not finding.is_suspicious:
                continue
            status = "Allowed" if self.is_allowed_finding(finding) else "New"
            records.append(
                self.upsert_triage(
                    kind="File",
                    stable_key=f"file:{finding.sha256 or finding.display_path}",
                    title=Path(finding.display_path).name or finding.display_path,
                    subject=finding.display_path,
                    risk_score=finding.risk_score,
                    risk_level=finding.risk_level,
                    reason_summary=finding.reason_summary,
                    sha256=finding.sha256,
                    source=finding.source,
                    status=status,
                    evidence_ids=[evidence.id] + ([origin_evidence.id] if origin_evidence else []),
                )
            )
        self._finish_ingestion(run.id)
        return records

    def ingest_startup(self, items: list[AuditItem], *, parent_run_id: str | None = None) -> list[TriageRecord]:
        started_at = utc_now_iso()
        statuses = collection_statuses(items, "startup")
        run = CollectionRun(
            id=run_id("startup", started_at, len(items)),
            kind="startup",
            status="Completed" if collection_complete(statuses) else "Limited",
            started_at=started_at,
            finished_at=utc_now_iso(),
            summary={"item_count": len(items), "suspicious_count": sum(1 for item in items if item.risk_score >= 25)},
            provider_statuses=statuses,
            metadata={"parent_run_id": parent_run_id or ""},
        )
        self.add_run(run)
        records = []
        for item in items:
            evidence = self.add_evidence(evidence_from_startup(item, run.id), save=False)
            if item.risk_score < 25:
                continue
            records.append(
                self.upsert_triage(
                    kind="Startup",
                    stable_key=f"startup:{item.location}:{item.name}:{item.command}",
                    title=item.name,
                    subject=f"{item.location}: {item.command}",
                    risk_score=item.risk_score,
                    risk_level=item.risk_level,
                    reason_summary=item.reason_summary,
                    source=item.location,
                    evidence_ids=[evidence.id],
                )
            )
        self._finish_ingestion(run.id)
        return records

    def ingest_processes(self, items: list[ProcessItem], *, parent_run_id: str | None = None) -> list[TriageRecord]:
        started_at = utc_now_iso()
        statuses = collection_statuses(items, "process")
        path_limited = sum(1 for item in items if not item.executable_path)
        run = CollectionRun(
            id=run_id("process", started_at, len(items)),
            kind="process",
            status="Completed" if collection_complete(statuses) else "Limited",
            started_at=started_at,
            finished_at=utc_now_iso(),
            summary={
                "process_count": len(items),
                "suspicious_count": sum(1 for item in items if item.risk_score >= 25),
                "path_limited_count": path_limited,
            },
            provider_statuses=statuses,
            metadata={"parent_run_id": parent_run_id or ""},
        )
        self.add_run(run)
        records = []
        for item in items:
            evidence = self.add_evidence(evidence_from_process(item, run.id), save=False)
            if item.risk_score < 25:
                continue
            records.append(
                self.upsert_triage(
                    kind="Process",
                    stable_key=f"process:{item.executable_path or item.name}",
                    title=item.name,
                    subject=item.executable_path or item.name,
                    risk_score=item.risk_score,
                    risk_level=item.risk_level,
                    reason_summary=item.reason_summary,
                    source=f"PID {item.pid}",
                    evidence_ids=[evidence.id],
                )
            )
        self._finish_ingestion(run.id)
        return records

    def ingest_behavior(self, summary: BehaviorSummary, *, parent_run_id: str | None = None) -> list[TriageRecord]:
        statuses = provider_statuses_from_mapping(summary.provider_status)
        protection_event_count = len(summary.protection_events) or sum(
            1 for event in summary.timeline_events if event.metadata.get("protection_control_event")
        )
        run = CollectionRun(
            id=run_id("behavior", summary.generated_at, summary.suspicious_count),
            kind="behavior",
            status="Completed" if collection_complete(statuses) else "Limited",
            started_at=summary.generated_at,
            finished_at=summary.generated_at,
            summary={
                "finding_count": len(summary.findings),
                "network_count": len(summary.network_connections),
                "timeline_count": len(summary.timeline_events),
                "protection_event_count": protection_event_count,
                "suspicious_count": summary.suspicious_count,
            },
            provider_statuses=statuses,
            metadata={"parent_run_id": parent_run_id or ""},
        )
        self.add_run(run)
        records = []
        for finding in summary.findings:
            evidence = self.add_evidence(evidence_from_behavior(finding, run.id), save=False)
            if finding.risk_score >= 25:
                records.append(
                    self.upsert_triage(
                        kind="Behavior",
                        stable_key=f"behavior:{finding.category}:{finding.subject}",
                        title=finding.category,
                        subject=finding.subject,
                        risk_score=finding.risk_score,
                        risk_level=finding.risk_level,
                        reason_summary=finding.reason_summary,
                        source=finding.source,
                        evidence_ids=[evidence.id],
                    )
                )
        for connection in summary.network_connections:
            evidence = self.add_evidence(evidence_from_network(connection, run.id), save=False)
            if connection.risk_score >= 25:
                remote = f"{connection.remote_address}:{connection.remote_port or ''}"
                records.append(
                    self.upsert_triage(
                        kind="Network",
                        stable_key=f"network:{remote}",
                        title=connection.process_name or connection.protocol,
                        subject=remote,
                        risk_score=connection.risk_score,
                        risk_level=connection.risk_level,
                        reason_summary=connection.reason_summary,
                        source=connection.state,
                        evidence_ids=[evidence.id],
                    )
                )
        seen_event_ids: set[str] = set()
        for event in summary.timeline_events:
            evidence = self.add_evidence(evidence_from_timeline_event(event, run.id), save=False)
            if evidence.id in seen_event_ids:
                continue
            seen_event_ids.add(evidence.id)
            if event.risk_score >= 25:
                is_protection_event = bool(event.metadata.get("protection_control_event"))
                records.append(
                    self.upsert_triage(
                        kind="Protection" if is_protection_event else "Timeline",
                        stable_key=f"event:{evidence.id}",
                        title=evidence.title if is_protection_event else event.category,
                        subject=event.subject,
                        risk_score=event.risk_score,
                        risk_level=event.risk_level,
                        reason_summary=event.reason_summary,
                        source=event.provider,
                        evidence_ids=[evidence.id],
                    )
                )
        unique_events = [self.evidence[identity] for identity in seen_event_ids]
        run.summary["timeline_observation_count"] = len(summary.timeline_events)
        run.summary["timeline_count"] = len(unique_events)
        run.summary["suspicious_count"] = (
            sum(item.risk_score >= 25 for item in summary.findings)
            + sum(item.risk_score >= 25 for item in summary.network_connections)
            + sum(item.risk_score >= 25 for item in unique_events)
        )
        if summary.timeline_events:
            run.summary["protection_event_count"] = sum(bool(item.metadata.get("protection_control_event")) for item in unique_events)
        self._finish_ingestion(run.id)
        return records

    def upsert_triage(
        self,
        kind: str,
        stable_key: str,
        title: str,
        subject: str,
        risk_score: int,
        risk_level: str,
        reason_summary: str,
        sha256: str | None = None,
        source: str = "",
        status: str = "New",
        evidence_ids: list[str] | None = None,
    ) -> TriageRecord:
        record_id = _stable_id(stable_key)
        if stable_key.startswith("event:") and evidence_ids:
            previous = next((record for record in self.triage.values()
                             if record.kind in {"Timeline", "Protection"}
                             and set(evidence_ids) & set(record.evidence_ids)), None)
            if previous:
                record_id = previous.id
        existing = self.triage.get(record_id)
        now = utc_now_iso()
        if existing:
            existing.title = title
            existing.subject = subject
            existing.risk_score = risk_score
            existing.risk_level = risk_level
            existing.reason_summary = reason_summary
            existing.sha256 = sha256
            existing.source = source
            existing.updated_at = now
            for evidence_id in evidence_ids or []:
                if evidence_id not in existing.evidence_ids:
                    existing.evidence_ids.append(evidence_id)
            if existing.status == "New" and status != "New":
                existing.status_history.append({"timestamp": now, "old": existing.status, "new": status})
                existing.status = status
            return existing
        record = TriageRecord(
            id=record_id,
            kind=kind,
            title=title,
            subject=subject,
            risk_score=risk_score,
            risk_level=risk_level,
            status=status,
            reason_summary=reason_summary,
            sha256=sha256,
            source=source,
            evidence_ids=list(evidence_ids or []),
            status_history=[{"timestamp": now, "old": "", "new": status}],
            created_at=now,
            updated_at=now,
        )
        self.triage[record_id] = record
        return record

    def update_triage_status(self, record_id: str, status: str, notes: str | None = None) -> None:
        record = self.triage.get(record_id)
        if record is None:
            return
        old_status = record.status
        if status in TRIAGE_STATUSES:
            record.status = status
            if status != old_status:
                record.status_history.append({"timestamp": utc_now_iso(), "old": old_status, "new": status})
                self._record_action("triage_status", "TriageRecord", record_id, old_status, status)
        if notes is not None:
            old_notes = record.notes
            record.notes = notes
            if notes != old_notes:
                self._record_action("triage_notes", "TriageRecord", record_id, note="Triage notes updated.")
        record.updated_at = utc_now_iso()
        self.save()

    def create_case(self, title: str | None = None) -> CaseRecord:
        now = utc_now_iso()
        case = CaseRecord(id=uuid4().hex, title=title or f"Investigation {now}", created_at=now, updated_at=now)
        self.cases[case.id] = case
        self._record_action("case_create", "CaseRecord", case.id, new_value=case.title)
        self.save()
        return case

    def add_triage_to_case(self, case_id: str, record_ids: list[str]) -> None:
        case = self.cases.get(case_id)
        if case is None:
            return
        for record_id in record_ids:
            if record_id in self.triage and record_id not in case.triage_ids:
                case.triage_ids.append(record_id)
                for evidence_id in self.triage[record_id].evidence_ids:
                    if evidence_id not in case.evidence_ids:
                        case.evidence_ids.append(evidence_id)
                self._record_action("case_add_triage", "CaseRecord", case_id, new_value=record_id)
        case.updated_at = utc_now_iso()
        self.save()

    def update_case_notes(self, case_id: str, notes: str) -> None:
        case = self.cases.get(case_id)
        if case is None:
            return
        old_notes = case.notes
        case.notes = notes
        case.updated_at = utc_now_iso()
        if notes != old_notes:
            self._record_action("case_notes", "CaseRecord", case_id, note="Case notes updated.")
        self.save()

    def create_baseline(
        self,
        name: str,
        startup_items: list[AuditItem],
        processes: list[ProcessItem],
        behavior: BehaviorSummary | None,
    ) -> BaselineSnapshot:
        now = utc_now_iso()
        baseline = BaselineSnapshot(
            id=uuid4().hex,
            name=name,
            startup_subjects=sorted({_startup_subject(item) for item in startup_items}),
            process_subjects=sorted({_process_subject(item) for item in processes}),
            network_subjects=sorted({_network_subject(item) for item in (behavior.network_connections if behavior else [])}),
            source_run_id=self._latest_run_id(),
            created_at=now,
        )
        self.baselines[baseline.id] = baseline
        self._record_action("baseline_create", "BaselineSnapshot", baseline.id, new_value=baseline.name)
        self.save()
        return baseline

    def compare_to_baseline(
        self,
        baseline_id: str,
        startup_items: list[AuditItem],
        processes: list[ProcessItem],
        behavior: BehaviorSummary | None,
    ) -> BaselineDiff | None:
        baseline = self.baselines.get(baseline_id)
        if baseline is None:
            return None
        current_startup = {_startup_subject(item) for item in startup_items}
        current_processes = {_process_subject(item) for item in processes}
        current_network = {_network_subject(item) for item in (behavior.network_connections if behavior else [])}
        diff = BaselineDiff(
            baseline_id=baseline.id,
            baseline_name=baseline.name,
            new_startup=sorted(current_startup - set(baseline.startup_subjects)),
            removed_startup=sorted(set(baseline.startup_subjects) - current_startup),
            new_processes=sorted(current_processes - set(baseline.process_subjects)),
            removed_processes=sorted(set(baseline.process_subjects) - current_processes),
            new_network=sorted(current_network - set(baseline.network_subjects)),
            removed_network=sorted(set(baseline.network_subjects) - current_network),
        )
        baseline.diff_history.append(diff.to_dict())
        self._record_action("baseline_compare", "BaselineSnapshot", baseline.id, note=f"{diff.change_count} change(s).")
        self.save()
        return diff

    def set_usn_checkpoint(self, checkpoint: UsnJournalCheckpoint, *, save: bool = True) -> UsnJournalCheckpoint:
        key = normalize_volume(checkpoint.volume).casefold()
        previous = self.usn_checkpoints.get(key)
        self.usn_checkpoints[key] = checkpoint
        if previous is None:
            self._record_action(
                "usn_checkpoint_create",
                "UsnJournalCheckpoint",
                checkpoint.id,
                new_value=str(checkpoint.next_usn),
                note=f"{checkpoint.volume} journal {checkpoint.journal_id}",
            )
        elif previous.journal_id != checkpoint.journal_id or previous.next_usn != checkpoint.next_usn:
            self._record_action(
                "usn_checkpoint_advance",
                "UsnJournalCheckpoint",
                checkpoint.id,
                old_value=str(previous.next_usn),
                new_value=str(checkpoint.next_usn),
                note=f"{checkpoint.volume} journal {checkpoint.journal_id}",
            )
        if save:
            self.save()
        return checkpoint

    def usn_checkpoint_for_volume(self, volume: str) -> UsnJournalCheckpoint | None:
        try:
            key = normalize_volume(volume).casefold()
        except ValueError:
            return None
        return self.usn_checkpoints.get(key)

    def sorted_usn_checkpoints(self) -> list[UsnJournalCheckpoint]:
        return sorted(self.usn_checkpoints.values(), key=lambda item: item.created_at, reverse=True)

    def ingest_usn_delta(self, delta: UsnJournalDelta) -> list[EvidenceItem]:
        run = CollectionRun(
            id=run_id("usn_delta", delta.collected_at, delta.volume, delta.journal_id, delta.start_usn, delta.next_usn),
            kind="usn_delta",
            status=delta.status,
            roots=[delta.volume],
            started_at=delta.collected_at,
            finished_at=delta.collected_at,
            summary={
                "volume": delta.volume,
                "journal_id": delta.journal_id,
                "start_usn": delta.start_usn,
                "next_usn": delta.next_usn,
                "record_count": len(delta.records),
                "truncated": delta.truncated,
                "parse_warning_count": len(delta.parse_warnings),
            },
            provider_statuses=[
                provider_status(
                    "usn_change_journal",
                    delta.status,
                    delta.detail,
                    "warning" if delta.status in {"Partial", "Reset required", "Failed"} else "success",
                    guidance="USN changes are file-system evidence, not process attribution.",
                    metadata={"volume": delta.volume, "journal_id": delta.journal_id},
                )
            ],
            metadata={
                "usn_start": delta.start_usn,
                "usn_next": delta.next_usn,
                "truncated": delta.truncated,
                "parse_warnings": list(delta.parse_warnings),
                "checkpoint_before": delta.checkpoint_before.to_dict() if delta.checkpoint_before else None,
                "checkpoint_after": delta.checkpoint_after.to_dict() if delta.checkpoint_after else None,
            },
        )
        self.add_run(run)
        evidence_items = [
            self.add_evidence(evidence_from_usn_change(record, run.id), save=False)
            for record in delta.records
        ]
        if delta.checkpoint_after is not None and delta.status in {"Collected", "No changes", "Partial"}:
            self.set_usn_checkpoint(delta.checkpoint_after, save=False)
        self._finish_ingestion(run.id)
        return evidence_items

    def latest_usn_delta(self) -> UsnJournalDelta | None:
        runs = [run for run in self.runs.values() if run.kind == "usn_delta"]
        if not runs:
            return None
        run = max(runs, key=lambda item: item.finished_at or item.started_at)
        records = [
            UsnChangeRecord.from_dict(item.raw_reference)
            for item in self.evidence.values()
            if item.source_run_id == run.id and item.type == "FileChange" and isinstance(item.raw_reference, dict)
        ]
        records.sort(key=lambda item: (item.usn, item.timestamp, item.file_name.casefold()))
        before_data = run.metadata.get("checkpoint_before") if isinstance(run.metadata, dict) else None
        after_data = run.metadata.get("checkpoint_after") if isinstance(run.metadata, dict) else None
        before = UsnJournalCheckpoint.from_dict(before_data) if isinstance(before_data, dict) else None
        after = UsnJournalCheckpoint.from_dict(after_data) if isinstance(after_data, dict) else None
        volume = str(run.summary.get("volume", run.roots[0] if run.roots else "?:"))
        detail = next(
            (status.detail for status in run.provider_statuses if status.provider == "usn_change_journal" and status.detail),
            f"Recovered {len(records)} persisted file change record(s) from workspace evidence.",
        )
        return UsnJournalDelta(
            volume=volume,
            journal_id=_workspace_int(run.summary.get("journal_id")),
            start_usn=_workspace_int(run.summary.get("start_usn")),
            next_usn=_workspace_int(run.summary.get("next_usn")),
            records=records,
            status=run.status,
            detail=detail,
            collected_at=run.finished_at or run.started_at,
            truncated=_workspace_bool(run.summary.get("truncated", False)),
            parse_warnings=[str(item) for item in run.metadata.get("parse_warnings", [])] if isinstance(run.metadata, dict) else [],
            checkpoint_before=before,
            checkpoint_after=after,
            metadata={"recovered_from_workspace": True},
        )

    def _latest_run_id(self) -> str | None:
        if not self.runs:
            return None
        return max(self.runs.values(), key=lambda run: run.finished_at or run.started_at).id

    def export_case_bundle(
        self,
        case_id: str,
        scan: ScanSummary | None = None,
        startup_items: list[AuditItem] | None = None,
        processes: list[ProcessItem] | None = None,
        behavior: BehaviorSummary | None = None,
        target_dir: Path | None = None,
        *, redact_sensitive: bool = True,
    ) -> Path:
        case = self.cases.get(case_id)
        if case is None:
            raise KeyError(f"Unknown case: {case_id}")
        target_dir = target_dir or reports_dir() / f"IronShield_Case_{_safe_name(case.title)}_{case.id[:8]}"
        target_dir.mkdir(parents=True, exist_ok=True)
        records = [self.triage[record_id] for record_id in case.triage_ids if record_id in self.triage]
        evidence_ids = set(case.evidence_ids)
        for record in records:
            evidence_ids.update(record.evidence_ids)
        evidence_items = [self.evidence[evidence_id] for evidence_id in sorted(evidence_ids) if evidence_id in self.evidence]
        event_fingerprints = {fingerprint for item in evidence_items
                              if (fingerprint := event_fingerprint_from_evidence(item))}
        link_items = [
            link
            for link in self.links
            if link.source_evidence_id in evidence_ids or link.target_evidence_id in evidence_ids
        ]
        run_ids = {value for item in evidence_items for value in source_run_ids(item)}
        runs = [self.runs[run_id] for run_id in sorted(run_ids) if run_id in self.runs]
        actions = [action for action in self.actions if action.target_id == case.id or action.target_id in case.triage_ids]
        timeline = build_timeline(runs, evidence_items, actions, evidence_ids=evidence_ids)
        payload = {
            "schema": "ironshield.case-bundle.v2",
            "generated_at": utc_now_iso(),
            "case": case.to_dict(),
            "triage": [record.to_dict() for record in records],
            "evidence": [item.to_dict() for item in evidence_items],
            "links": [link.to_dict() for link in link_items],
            "timeline": [entry.to_dict() for entry in timeline],
            "runs": [run.to_dict() for run in runs],
            "event_reviews": [
                review.to_dict()
                for review in self.event_reviews.values()
                if review.fingerprint in event_fingerprints or any(evidence_id in evidence_ids for evidence_id in review.evidence_ids)
            ],
            "actions": [action.to_dict() for action in actions],
            "scan": scan.to_dict() if scan else None,
            "startup_items": [item.to_dict() for item in startup_items or []],
            "processes": [item.to_dict() for item in processes or []],
            "behavior": behavior.to_dict() if behavior else None,
            "allowlist": [entry.to_dict() for entry in self.allowlist],
        }
        bundle_path = target_dir / "case-bundle.json"
        notes_path = target_dir / "case-notes.md"
        summary_path = target_dir / "case-summary.html"
        for target in (bundle_path, notes_path, summary_path, target_dir / "case-manifest.json"):
            validate_output(target, scan.roots if scan else (), protected_root=app_data_dir())
        display_case, display_records, display_evidence, display_timeline = case, records, evidence_items, timeline
        if redact_sensitive:
            payload = redact(payload)
            display_case, display_records, display_evidence, display_timeline = redact((case, records, evidence_items, timeline))
        payload["sensitive_fields_redacted"] = redact_sensitive
        safe_write_text(bundle_path, json.dumps(payload, indent=2))
        safe_write_text(notes_path, _case_markdown(display_case, display_records, display_evidence, display_timeline))
        safe_write_text(summary_path, _case_html(display_case, display_records, display_evidence, display_timeline))
        manifest = {
            "schema": "ironshield.case-manifest.v1",
            "generated_at": utc_now_iso(),
            "workspace_schema": WORKSPACE_SCHEMA,
            "case_id": case.id,
            "source_run_ids": sorted(run_ids),
            "files": [
                {"name": path.name, "sha256": sha256_file(path)}
                for path in (bundle_path, notes_path, summary_path)
            ],
            "excluded": ["Suspicious binaries are not copied into case bundles by default."],
        }
        safe_write_text(target_dir / "case-manifest.json", json.dumps(manifest, indent=2))
        case.export_history.append({"timestamp": utc_now_iso(), "path": str(target_dir)})
        self._record_action("case_export", "CaseRecord", case.id, note=str(target_dir))
        self.save()
        return target_dir

    def sorted_triage(self) -> list[TriageRecord]:
        return sorted(self.triage.values(), key=lambda item: (self.triage_display_status(item) != "New", -item.risk_score, item.updated_at), reverse=False)

    def sorted_cases(self) -> list[CaseRecord]:
        return sorted(self.cases.values(), key=lambda item: item.updated_at, reverse=True)

    def sorted_baselines(self) -> list[BaselineSnapshot]:
        return sorted(self.baselines.values(), key=lambda item: item.created_at, reverse=True)


def event_fingerprint_from_evidence(evidence: EvidenceItem | None) -> str:
    if evidence is None:
        return ""
    metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
    fingerprint = str(metadata.get("event_fingerprint", "")).strip()
    if fingerprint:
        return fingerprint
    raw_reference = evidence.raw_reference if isinstance(evidence.raw_reference, dict) else {}
    raw_metadata = raw_reference.get("metadata", {})
    if isinstance(raw_metadata, dict):
        fingerprint = str(raw_metadata.get("event_fingerprint", "")).strip()
        if fingerprint:
            return fingerprint
    if evidence.type == "Timeline":
        provider = str(metadata.get("provider", "")).strip()
        event_id = str(metadata.get("event_id", "")).strip()
        return stable_id("event-review", provider, event_id, evidence.observed_at, evidence.subject)
    return ""


def _flatten_findings(findings: list[ScanFinding]) -> list[ScanFinding]:
    flattened: list[ScanFinding] = []
    for finding in findings:
        flattened.append(finding)
        flattened.extend(_flatten_findings(finding.children))
    return flattened


def _stable_id(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:24]


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _redact_detailed_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    sensitive_detail_keys = {
        "command_line",
        "message",
        "raw_message",
        "raw_xml",
        "script_block_text",
        "old_value",
        "new_value",
        "xml",
    }
    return {
        key: "[REDACTED BY RETENTION POLICY]" if str(key).casefold() in sensitive_detail_keys else value
        for key, value in metadata.items()
    }


def _normalize_allowlist_value(kind: str, value: str) -> str:
    if kind in {"path", "signer"}:
        return value.casefold()
    return value.strip().casefold()


def _startup_subject(item: AuditItem) -> str:
    return f"{item.location}|{item.name}|{item.command}".casefold()


def _process_subject(item: ProcessItem) -> str:
    return (item.executable_path or item.name).casefold()


def _network_subject(item) -> str:
    return f"{item.protocol}|{item.remote_address}|{item.remote_port or ''}".casefold()


def _safe_name(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")
    return safe[:60] or "Case"


def _case_markdown(
    case: CaseRecord,
    records: list[TriageRecord],
    evidence_items: list[EvidenceItem] | None = None,
    timeline: list[TimelineEntry] | None = None,
) -> str:
    evidence_items = evidence_items or []
    timeline = timeline or []
    lines = [
        "# IronShield Case Bundle",
        "",
        f"- Case: {case.title}",
        f"- Status: {case.status}",
        f"- Severity: {case.severity}",
        f"- Generated: {utc_now_iso()}",
        "",
        "## Notes",
        "",
        case.notes or "No case notes.",
        "",
        "## Triage Items",
        "",
        "| Status | Risk | Score | Kind | Subject | Reasons |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for record in records:
        lines.append(
            f"| {_md(record.status)} | {_md(record.risk_level)} | {record.risk_score} | "
            f"{_md(record.kind)} | {_md(record.subject)} | {_md(record.reason_summary)} |"
        )
    if not records:
        lines.append("|  |  | 0 |  | No triage items attached |  |")
    lines.extend(["", "## Evidence", "", "| Risk | Score | Type | Subject | Reasons |", "| --- | ---: | --- | --- | --- |"])
    for item in evidence_items:
        lines.append(
            f"| {_md(item.risk_level)} | {item.risk_score} | {_md(item.type)} | {_md(item.subject)} | {_md(item.reason_summary)} |"
        )
    if not evidence_items:
        lines.append("| Clean | 0 |  | No linked evidence |  |")
    lines.extend(["", "## Timeline", "", "| Time | Kind | Subject | Detail |", "| --- | --- | --- | --- |"])
    for entry in timeline:
        lines.append(f"| {_md(entry.timestamp)} | {_md(entry.kind)} | {_md(entry.subject)} | {_md(entry.detail)} |")
    if not timeline:
        lines.append("|  |  | No timeline entries |  |")
    lines.append("")
    return "\n".join(lines)


def _case_html(
    case: CaseRecord,
    records: list[TriageRecord],
    evidence_items: list[EvidenceItem] | None = None,
    timeline: list[TimelineEntry] | None = None,
) -> str:
    evidence_items = evidence_items or []
    timeline = timeline or []
    rows = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>IronShield Case Bundle</title>",
        "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#17202a}table{border-collapse:collapse;width:100%}th,td{border:1px solid #d8dee6;padding:8px;text-align:left;vertical-align:top}th{background:#eef2f6}</style>",
        "</head><body>",
        f"<h1>{html.escape(case.title)}</h1>",
        f"<p>Status: {html.escape(case.status)} | Severity: {html.escape(case.severity)} | Generated: {html.escape(utc_now_iso())}</p>",
        f"<h2>Notes</h2><p>{html.escape(case.notes or 'No case notes.')}</p>",
        "<h2>Triage Items</h2><table><tr><th>Status</th><th>Risk</th><th>Score</th><th>Kind</th><th>Subject</th><th>Reasons</th></tr>",
    ]
    for record in records:
        rows.append(
            "<tr>"
            f"<td>{html.escape(record.status)}</td><td>{html.escape(record.risk_level)}</td><td>{record.risk_score}</td>"
            f"<td>{html.escape(record.kind)}</td><td>{html.escape(record.subject)}</td><td>{html.escape(record.reason_summary)}</td>"
            "</tr>"
        )
    rows.append("</table>")
    rows.append("<h2>Evidence</h2><table><tr><th>Risk</th><th>Score</th><th>Type</th><th>Subject</th><th>Reasons</th></tr>")
    for item in evidence_items:
        rows.append(
            "<tr>"
            f"<td>{html.escape(item.risk_level)}</td><td>{item.risk_score}</td><td>{html.escape(item.type)}</td>"
            f"<td>{html.escape(item.subject)}</td><td>{html.escape(item.reason_summary)}</td>"
            "</tr>"
        )
    if not evidence_items:
        rows.append("<tr><td>Clean</td><td>0</td><td></td><td>No linked evidence</td><td></td></tr>")
    rows.append("</table>")
    rows.append("<h2>Timeline</h2><table><tr><th>Time</th><th>Kind</th><th>Subject</th><th>Detail</th></tr>")
    for entry in timeline:
        rows.append(
            "<tr>"
            f"<td>{html.escape(entry.timestamp)}</td><td>{html.escape(entry.kind)}</td>"
            f"<td>{html.escape(entry.subject)}</td><td>{html.escape(entry.detail)}</td>"
            "</tr>"
        )
    if not timeline:
        rows.append("<tr><td></td><td></td><td>No timeline entries</td><td></td></tr>")
    rows.extend(["</table>", "</body></html>"])
    return "\n".join(rows)


def _md(value: str) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\n", "<br>")


def _workspace_int(value: object, default: int = 0) -> int:
    try:
        return int(value) if value is not None and value != "" else default
    except (TypeError, ValueError):
        return default


def _workspace_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().casefold() in {"1", "true", "yes", "on"}
