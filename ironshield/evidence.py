from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

from .models import (
    AuditItem,
    BehaviorFinding,
    DetectionReason,
    DownloadOriginChain,
    NetworkConnection,
    ProcessItem,
    ScanFinding,
    TimelineEvent,
    risk_level,
    utc_now_iso,
)
from .providers import ProviderStatus
from .usn_journal import UsnChangeRecord
from .identity import digest, event_record_key, normalize_event_process, process_key


WORKSPACE_SCHEMA = "ironshield.workspace.v2"
PATH_EXTENSIONS = ("exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "msi", "scr", "com", "hta")
PATH_PATTERN = re.compile(
    r"\"([^\"]+\.(?:" + "|".join(PATH_EXTENSIONS) + r"))\""
    r"|((?:[A-Za-z]:\\|\\\\)[^\s\"<>|]+\.(?:" + "|".join(PATH_EXTENSIONS) + r"))(?=$|[\s\"'<>|;&)])",
    re.IGNORECASE,
)


@dataclass
class CollectionRun:
    id: str
    kind: str
    status: str = "Completed"
    roots: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=utc_now_iso)
    finished_at: str = field(default_factory=utc_now_iso)
    summary: dict[str, Any] = field(default_factory=dict)
    provider_statuses: list[ProviderStatus] = field(default_factory=list)
    case_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "status": self.status,
            "roots": self.roots,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary,
            "provider_statuses": [status.to_dict() for status in self.provider_statuses],
            "case_ids": list(self.case_ids),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CollectionRun":
        return cls(
            id=str(data.get("id", stable_id("run", data.get("kind", ""), data.get("started_at", "")))),
            kind=str(data.get("kind", "")),
            status=str(data.get("status", "Completed")),
            roots=[str(item) for item in data.get("roots", [])],
            started_at=str(data.get("started_at", utc_now_iso())),
            finished_at=str(data.get("finished_at", data.get("started_at", utc_now_iso()))),
            summary=dict(data.get("summary", {})),
            provider_statuses=[
                item if isinstance(item, ProviderStatus) else ProviderStatus.from_dict(item)
                for item in data.get("provider_statuses", [])
                if isinstance(item, (ProviderStatus, dict))
            ],
            case_ids=[str(item) for item in data.get("case_ids", [])],
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


@dataclass
class EvidenceItem:
    id: str
    type: str
    source_run_id: str | None
    title: str
    subject: str
    normalized_subject: str
    risk_score: int = 0
    risk_level: str = "Clean"
    reason_codes: list[str] = field(default_factory=list)
    reason_summary: str = ""
    observed_at: str = field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)
    detail: str = ""
    raw_reference: dict[str, Any] = field(default_factory=dict)
    case_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "source_run_id": self.source_run_id,
            "title": self.title,
            "subject": self.subject,
            "normalized_subject": self.normalized_subject,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reason_codes": self.reason_codes,
            "reason_summary": self.reason_summary,
            "observed_at": self.observed_at,
            "metadata": self.metadata,
            "detail": self.detail,
            "raw_reference": dict(self.raw_reference),
            "case_ids": list(self.case_ids),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceItem":
        score = int(data.get("risk_score", 0))
        return cls(
            id=str(data.get("id", stable_id("evidence", data.get("type", ""), data.get("subject", "")))),
            type=str(data.get("type", "")),
            source_run_id=data.get("source_run_id"),
            title=str(data.get("title", "")),
            subject=str(data.get("subject", "")),
            normalized_subject=str(data.get("normalized_subject", normalize_subject(str(data.get("subject", ""))))),
            risk_score=score,
            risk_level=str(data.get("risk_level", risk_level(score))),
            reason_codes=[str(item) for item in data.get("reason_codes", [])],
            reason_summary=str(data.get("reason_summary", "")),
            observed_at=str(data.get("observed_at", utc_now_iso())),
            metadata=dict(data.get("metadata", {})),
            detail=str(data.get("detail", "")),
            raw_reference=dict(data.get("raw_reference", {})) if isinstance(data.get("raw_reference", {}), dict) else {},
            case_ids=[str(item) for item in data.get("case_ids", [])],
        )


@dataclass(frozen=True)
class EvidenceLink:
    source_evidence_id: str
    target_evidence_id: str
    relationship: str
    confidence: str
    explanation: str
    created_at: str = field(default_factory=utc_now_iso)
    identity_version: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_evidence_id": self.source_evidence_id,
            "target_evidence_id": self.target_evidence_id,
            "relationship": self.relationship,
            "confidence": self.confidence,
            "explanation": self.explanation,
            "created_at": self.created_at,
            "identity_version": self.identity_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceLink":
        return cls(
            source_evidence_id=str(data.get("source_evidence_id", "")),
            target_evidence_id=str(data.get("target_evidence_id", "")),
            relationship=str(data.get("relationship", "")),
            confidence=str(data.get("confidence", "contextual")),
            explanation=str(data.get("explanation", "")),
            created_at=str(data.get("created_at", utc_now_iso())),
            identity_version=int(data.get("identity_version", 0)),
        )


@dataclass
class UserAction:
    id: str
    action_type: str
    target_type: str
    target_id: str
    timestamp: str = field(default_factory=utc_now_iso)
    old_value: str | None = None
    new_value: str | None = None
    note: str = ""
    case_id: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "timestamp": self.timestamp,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "note": self.note,
            "case_id": self.case_id,
            "evidence_ids": list(self.evidence_ids),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UserAction":
        return cls(
            id=str(data.get("id", stable_id("action", data.get("action_type", ""), data.get("target_id", ""), data.get("timestamp", "")))),
            action_type=str(data.get("action_type", "")),
            target_type=str(data.get("target_type", "")),
            target_id=str(data.get("target_id", "")),
            timestamp=str(data.get("timestamp", utc_now_iso())),
            old_value=data.get("old_value"),
            new_value=data.get("new_value"),
            note=str(data.get("note", "")),
            case_id=data.get("case_id"),
            evidence_ids=[str(item) for item in data.get("evidence_ids", [])],
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


def stable_id(*parts: object, length: int = 24) -> str:
    joined = "|".join(str(part) for part in parts)
    return hashlib.sha256(joined.encode("utf-8", errors="ignore")).hexdigest()[:length]


def normalize_subject(value: str) -> str:
    return " ".join(str(value or "").strip().replace("/", "\\").split()).casefold()


def normalize_path(value: str | None) -> str:
    text = str(value or "").strip()
    while len(text) >= 2 and text[0] in {'"', "'"} and text[-1] == text[0]:
        text = text[1:-1].strip()
    if not text:
        return ""
    if text.casefold().startswith("\\\\?\\unc\\"):
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\"):
        text = text[4:]
    text = text.replace("/", "\\")
    try:
        text = str(PureWindowsPath(text))
    except (TypeError, ValueError):
        pass
    if len(text) > 3:
        text = text.rstrip("\\")
    return text.casefold()


def endpoint_key(protocol: str | None, remote_address: str | None, remote_port: int | None, domain: str | None = None) -> str:
    host = str(domain or remote_address or "").strip().casefold()
    proto = str(protocol or "").strip().casefold()
    port = "" if remote_port is None else str(remote_port)
    return f"{proto}:{host}:{port}"


def extract_paths_from_command(command: str | None) -> list[str]:
    paths: list[str] = []
    for match in PATH_PATTERN.finditer(str(command or "")):
        path = match.group(1) or match.group(2)
        normalized = normalize_path(path)
        if normalized and normalized not in paths:
            paths.append(normalized)
    return paths


def run_id(kind: str, started_at: str, *parts: object) -> str:
    return stable_id("run", kind, started_at, *parts)


def user_action(action_type: str, target_type: str, target_id: str, old_value: str | None = None, new_value: str | None = None, note: str = "") -> UserAction:
    timestamp = utc_now_iso()
    return UserAction(
        id=stable_id("action", action_type, target_type, target_id, timestamp, old_value, new_value),
        action_type=action_type,
        target_type=target_type,
        target_id=target_id,
        timestamp=timestamp,
        old_value=old_value,
        new_value=new_value,
        note=note,
    )


def evidence_from_scan_finding(finding: ScanFinding, source_run_id: str | None = None) -> EvidenceItem:
    key = digest(normalize_path(finding.display_path or finding.path), finding.sha256 or "")
    metadata = {
        "path": finding.path,
        "display_path": finding.display_path,
        "sha256": finding.sha256,
        "size": finding.size,
        "file_type": finding.file_type,
        "source": finding.source,
        "cached": finding.cached,
        "error": finding.error,
        "normalized_path": normalize_path(finding.display_path or finding.path),
    }
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "file", key),
        type="File",
        source_run_id=source_run_id,
        title=Path(finding.display_path).name or finding.display_path,
        subject=finding.display_path,
        normalized_subject=normalize_subject(finding.display_path),
        risk_score=finding.risk_score,
        risk_level=finding.risk_level,
        reason_codes=_reason_codes(finding.reasons),
        reason_summary=finding.reason_summary,
        observed_at=finding.scanned_at,
        metadata=metadata,
        detail=finding.reason_summary,
        raw_reference=finding.to_dict(),
    )


def evidence_from_startup(item: AuditItem, source_run_id: str | None = None) -> EvidenceItem:
    subject = f"{item.location}: {item.command}"
    metadata = {
        "name": item.name,
        "location": item.location,
        "command": item.command,
        "resolved_path": item.resolved_path,
        "normalized_resolved_path": normalize_path(item.resolved_path),
        "extracted_paths": extract_paths_from_command(item.command),
        "exists": item.exists,
        "signature_status": item.signature_status,
        "signer": item.signer,
    }
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "startup", item.location, item.name, item.command),
        type="Startup",
        source_run_id=source_run_id,
        title=item.name,
        subject=subject,
        normalized_subject=normalize_path(item.resolved_path) or normalize_subject(subject),
        risk_score=item.risk_score,
        risk_level=item.risk_level,
        reason_codes=_reason_codes(item.reasons),
        reason_summary=item.reason_summary,
        metadata=metadata,
        detail=item.reason_summary,
        raw_reference=item.to_dict(),
    )


def evidence_from_process(item: ProcessItem, source_run_id: str | None = None) -> EvidenceItem:
    subject = item.executable_path or item.name
    metadata = {
        "pid": item.pid,
        "name": item.name,
        "process_name": item.name,
        "executable_path": item.executable_path,
        "normalized_executable_path": normalize_path(item.executable_path),
        "signature_status": item.signature_status,
        "signer": item.signer,
        "parent_pid": item.parent_pid,
        "parent_name": item.parent_name,
        "parent_path": item.parent_path,
        "normalized_parent_path": normalize_path(item.parent_path),
        "command_line": item.command_line,
        "process_created_at": item.process_created_at,
        "parent_process_created_at": item.parent_process_created_at,
        "computer": item.computer,
    }
    metadata["process_identity_quality"] = "pid_created" if process_key(metadata) else "snapshot_only"
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "process", item.pid, item.process_created_at, subject),
        type="Process",
        source_run_id=source_run_id,
        title=item.name,
        subject=subject,
        normalized_subject=normalize_path(item.executable_path) or normalize_subject(subject),
        risk_score=item.risk_score,
        risk_level=item.risk_level,
        reason_codes=_reason_codes(item.reasons),
        reason_summary=item.reason_summary,
        metadata=metadata,
        detail=item.reason_summary,
        raw_reference=item.to_dict(),
    )


def evidence_from_behavior(finding: BehaviorFinding, source_run_id: str | None = None) -> EvidenceItem:
    metadata = {"category": finding.category, "source": finding.source, "detail": finding.detail}
    metadata.update(finding.metadata)
    if metadata.get("process_path"):
        metadata["normalized_process_path"] = normalize_path(str(metadata.get("process_path")))
    if metadata.get("parent_path"):
        metadata["normalized_parent_path"] = normalize_path(str(metadata.get("parent_path")))
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "behavior", finding.category, finding.subject,
                     metadata.get("pid"), metadata.get("process_created_at")),
        type="Behavior",
        source_run_id=source_run_id,
        title=finding.category,
        subject=finding.subject,
        normalized_subject=normalize_subject(finding.subject),
        risk_score=finding.risk_score,
        risk_level=finding.risk_level,
        reason_codes=_reason_codes(finding.reasons),
        reason_summary=finding.reason_summary,
        observed_at=finding.observed_at,
        metadata=metadata,
        detail=finding.detail or finding.reason_summary,
        raw_reference=finding.to_dict(),
    )


def evidence_from_network(connection: NetworkConnection, source_run_id: str | None = None) -> EvidenceItem:
    remote = f"{connection.remote_address}:{connection.remote_port or ''}"
    endpoint = endpoint_key(connection.protocol, connection.remote_address, connection.remote_port, connection.domain)
    metadata = {
        "protocol": connection.protocol,
        "local_address": connection.local_address,
        "local_port": connection.local_port,
        "remote_address": connection.remote_address,
        "remote_port": connection.remote_port,
        "endpoint": endpoint,
        "state": connection.state,
        "pid": connection.pid,
        "process_name": connection.process_name,
        "domain": connection.domain,
        "first_seen": connection.first_seen,
    }
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "network", connection.protocol, remote, connection.pid,
                     connection.local_address, connection.local_port),
        type="Network",
        source_run_id=source_run_id,
        title=connection.process_name or connection.protocol,
        subject=remote,
        normalized_subject=endpoint,
        risk_score=connection.risk_score,
        risk_level=connection.risk_level,
        reason_codes=_reason_codes(connection.reasons),
        reason_summary=connection.reason_summary,
        metadata=metadata,
        detail=connection.reason_summary,
        raw_reference=connection.to_dict(),
    )


def evidence_from_timeline_event(event: TimelineEvent, source_run_id: str | None = None) -> EvidenceItem:
    metadata = {
        "provider": event.provider,
        "event_id": event.event_id,
        "category": event.category,
        "detail": event.detail,
    }
    metadata.update(event.metadata)
    normalize_event_process(event.provider, event.event_id, metadata)
    if metadata.get("pid") or metadata.get("process_guid"):
        identity = process_key(metadata)
        metadata["process_identity_quality"] = identity[0] if identity else "incomplete"
    record_key = event_record_key(event.provider, event.event_id, event.timestamp, metadata)
    metadata["event_identity"] = record_key
    metadata["event_identity_quality"] = "source_record" if record_key else "collection_only"
    metadata["source_run_ids"] = [source_run_id] if source_run_id else []
    if record_key:
        metadata["event_fingerprint"] = record_key
    title = event.category
    if metadata.get("protection_control_event"):
        control_label = {
            "ASR": "ASR",
            "ControlledFolderAccess": "Controlled Folder Access",
            "NetworkProtection": "Network Protection",
            "DefenderConfig": "Configuration",
        }.get(str(metadata.get("control", "")), str(metadata.get("control", "control")))
        title = f"Defender {control_label} {metadata.get('mode', '')}".strip()
    if metadata.get("process_path"):
        metadata["normalized_process_path"] = normalize_path(str(metadata["process_path"]))
    if metadata.get("target") and _looks_like_windows_path(str(metadata["target"])):
        metadata["normalized_target_path"] = normalize_path(str(metadata["target"]))
    for key in ("Image", "New Process Name", "ProcessName", "ParentImage", "Creator Process Name", "ParentProcessName", "TargetImage"):
        if metadata.get(key):
            metadata[f"normalized_{key}"] = normalize_path(str(metadata[key]))
    return EvidenceItem(
        id=digest("event-evidence-v2", record_key) if record_key else digest(
            "event-observation-v2", source_run_id, event.provider, event.event_id,
            event.timestamp, event.subject, event.detail, event.metadata),
        type="Timeline",
        source_run_id=source_run_id,
        title=title,
        subject=event.subject,
        normalized_subject=normalize_subject(event.subject),
        risk_score=event.risk_score,
        risk_level=event.risk_level,
        reason_codes=_reason_codes(event.reasons),
        reason_summary=event.reason_summary,
        observed_at=event.timestamp,
        metadata=metadata,
        detail=event.detail or event.reason_summary,
        raw_reference=event.to_dict(),
    )


def evidence_from_usn_change(record: UsnChangeRecord, source_run_id: str | None = None) -> EvidenceItem:
    subject = record.path or record.file_name or record.file_reference_number
    reason_text = (
        f"NTFS recorded {record.change_type.replace('_', ' ')} activity. "
        "A file-system change is context for investigation, not a malware verdict."
    )
    metadata = {
        "provider": "Windows USN Change Journal",
        "volume": record.volume,
        "journal_id": record.journal_id,
        "usn": record.usn,
        "change_type": record.change_type,
        "reason_mask": record.reason_mask,
        "reason_flags": list(record.reason_flags),
        "file_reference_number": record.file_reference_number,
        "parent_file_reference_number": record.parent_file_reference_number,
        "file_name": record.file_name,
        "path": record.path,
        "normalized_path": normalize_path(record.path),
        "is_directory": record.is_directory,
        "confidence": record.confidence,
        "parse_warnings": list(record.parse_warnings),
    }
    metadata.update(record.metadata)
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "usn-change", record.id),
        type="FileChange",
        source_run_id=source_run_id,
        title=record.summary.split(":", 1)[0] or "File changed",
        subject=subject or "Unknown file",
        normalized_subject=normalize_path(record.path) or normalize_subject(subject),
        risk_score=0,
        risk_level="Clean",
        reason_codes=[f"usn_{record.change_type}"],
        reason_summary=reason_text,
        observed_at=record.timestamp,
        metadata=metadata,
        detail=record.summary,
        raw_reference=record.to_dict(),
    )


def evidence_from_download_origin(
    chain: DownloadOriginChain,
    source_run_id: str | None = None,
) -> EvidenceItem:
    metadata = {
        "download_origin_chain": True,
        "path": chain.subject_path,
        "normalized_path": normalize_path(chain.subject_path),
        "zone_id": chain.zone_id,
        "zone_name": chain.zone_name,
        "host_url": chain.host_url,
        "referrer_url": chain.referrer_url,
        "origin_host": chain.origin_host,
        "referrer_host": chain.referrer_host,
        "last_writer_package_family_name": chain.last_writer_package_family_name,
        "path_context": chain.path_context,
        "archive_ancestors": list(chain.archive_ancestors),
        "normalized_archive_ancestors": [normalize_path(item) for item in chain.archive_ancestors],
        "confidence": chain.confidence,
        "parse_warnings": list(chain.parse_warnings),
        "source": chain.source,
    }
    metadata.update(chain.metadata)
    return EvidenceItem(
        id=stable_id(
            "evidence",
            source_run_id or "no-run",
            "download-origin",
            chain.subject_path,
            chain.zone_id,
            chain.host_url,
            chain.referrer_url,
        ),
        type="DownloadOrigin",
        source_run_id=source_run_id,
        title=f"Download origin: {Path(chain.subject_path).name or chain.subject_path}",
        subject=chain.subject_path,
        normalized_subject=normalize_path(chain.subject_path) or normalize_subject(chain.subject_path),
        risk_score=chain.risk_score,
        risk_level=chain.severity,
        reason_codes=[f"origin_{link.kind}" for link in chain.links],
        reason_summary=chain.summary or "Download-origin metadata requires surrounding context.",
        observed_at=chain.analyzed_at,
        metadata=metadata,
        detail=chain.summary,
        raw_reference=chain.to_dict(),
    )


def evidence_from_provider_status(status: ProviderStatus, source_run_id: str | None = None) -> EvidenceItem:
    provider_name = status.provider
    return EvidenceItem(
        id=stable_id("evidence", source_run_id or "no-run", "provider", provider_name, status.status, status.finished_at),
        type="Provider",
        source_run_id=source_run_id,
        title=provider_name,
        subject=status.status,
        normalized_subject=normalize_subject(f"{provider_name}:{status.status}"),
        risk_score=0,
        risk_level="Clean",
        reason_codes=[] if status.severity in {"info", "success"} else [f"provider_{normalize_subject(status.status).replace(' ', '_')}"],
        reason_summary=status.detail,
        observed_at=status.finished_at or utc_now_iso(),
        metadata=status.to_dict(),
        detail=status.detail or status.guidance,
        raw_reference=status.to_dict(),
    )


def evidence_from_audit_item(item: AuditItem, source_run_id: str | None = None) -> EvidenceItem:
    return evidence_from_startup(item, source_run_id)


def evidence_from_process_item(item: ProcessItem, source_run_id: str | None = None) -> EvidenceItem:
    return evidence_from_process(item, source_run_id)


def evidence_from_behavior_finding(finding: BehaviorFinding, source_run_id: str | None = None) -> EvidenceItem:
    return evidence_from_behavior(finding, source_run_id)


def evidence_from_network_connection(connection: NetworkConnection, source_run_id: str | None = None) -> EvidenceItem:
    return evidence_from_network(connection, source_run_id)


def _reason_codes(reasons: list[DetectionReason]) -> list[str]:
    return [reason.code for reason in reasons]


def _looks_like_windows_path(value: str) -> bool:
    normalized = value.strip().replace("/", "\\")
    return bool(re.match(r"^(?:[A-Za-z]:\\|\\\\)", normalized))
