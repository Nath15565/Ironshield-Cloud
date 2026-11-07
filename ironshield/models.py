from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def risk_level(score: int) -> str:
    if score <= 0:
        return "Clean"
    if score < 25:
        return "Low"
    if score < 60:
        return "Medium"
    if score < 85:
        return "High"
    return "Critical"


@dataclass(frozen=True)
class DetectionReason:
    code: str
    label: str
    detail: str
    score: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "label": self.label,
            "detail": self.detail,
            "score": self.score,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionReason":
        return cls(
            code=str(data.get("code", "")),
            label=str(data.get("label", "")),
            detail=str(data.get("detail", "")),
            score=int(data.get("score", 0)),
        )


@dataclass(frozen=True)
class DownloadOriginLink:
    kind: str
    value: str
    detail: str
    confidence: str = "contextual"
    observed_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "detail": self.detail,
            "confidence": self.confidence,
            "observed_at": self.observed_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DownloadOriginLink":
        return cls(
            kind=str(data.get("kind", "")),
            value=str(data.get("value", "")),
            detail=str(data.get("detail", "")),
            confidence=str(data.get("confidence", "contextual")),
            observed_at=_optional_model_text(data.get("observed_at")),
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


@dataclass(frozen=True)
class DownloadOriginChain:
    subject_path: str
    analyzed_at: str
    source: str
    zone_id: int | None = None
    zone_name: str = "Unknown"
    host_url: str | None = None
    referrer_url: str | None = None
    origin_host: str | None = None
    referrer_host: str | None = None
    last_writer_package_family_name: str | None = None
    path_context: str | None = None
    archive_ancestors: list[str] = field(default_factory=list)
    links: list[DownloadOriginLink] = field(default_factory=list)
    summary: str = ""
    confidence: str = "contextual"
    severity: str = "Clean"
    risk_score: int = 0
    parse_warnings: list[str] = field(default_factory=list)
    raw_reference: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def indicates_external_origin(self) -> bool:
        return self.zone_id in {3, 4}

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_path": self.subject_path,
            "analyzed_at": self.analyzed_at,
            "source": self.source,
            "zone_id": self.zone_id,
            "zone_name": self.zone_name,
            "host_url": self.host_url,
            "referrer_url": self.referrer_url,
            "origin_host": self.origin_host,
            "referrer_host": self.referrer_host,
            "last_writer_package_family_name": self.last_writer_package_family_name,
            "path_context": self.path_context,
            "archive_ancestors": list(self.archive_ancestors),
            "links": [link.to_dict() for link in self.links],
            "summary": self.summary,
            "confidence": self.confidence,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "parse_warnings": list(self.parse_warnings),
            "raw_reference": dict(self.raw_reference),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DownloadOriginChain":
        score = _model_int(data.get("risk_score"), 0)
        zone_value = data.get("zone_id")
        zone_id = None if zone_value is None or zone_value == "" else _model_int(zone_value, 0)
        return cls(
            subject_path=str(data.get("subject_path", "")),
            analyzed_at=str(data.get("analyzed_at", utc_now_iso())),
            source=str(data.get("source", "")),
            zone_id=zone_id,
            zone_name=str(data.get("zone_name", "Unknown")),
            host_url=_optional_model_text(data.get("host_url")),
            referrer_url=_optional_model_text(data.get("referrer_url")),
            origin_host=_optional_model_text(data.get("origin_host")),
            referrer_host=_optional_model_text(data.get("referrer_host")),
            last_writer_package_family_name=_optional_model_text(data.get("last_writer_package_family_name")),
            path_context=_optional_model_text(data.get("path_context")),
            archive_ancestors=_model_string_list(data.get("archive_ancestors")),
            links=[
                DownloadOriginLink.from_dict(item)
                for item in data.get("links", [])
                if isinstance(item, dict)
            ],
            summary=str(data.get("summary", "")),
            confidence=str(data.get("confidence", "contextual")),
            severity=str(data.get("severity", risk_level(score))),
            risk_score=score,
            parse_warnings=_model_string_list(data.get("parse_warnings")),
            raw_reference=(
                dict(data.get("raw_reference", {}))
                if isinstance(data.get("raw_reference", {}), dict)
                else {}
            ),
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


@dataclass(frozen=True)
class ScoreAdjustment:
    code: str
    label: str
    detail: str
    delta: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "label": self.label,
            "detail": self.detail,
            "delta": self.delta,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScoreAdjustment":
        return cls(
            code=str(data.get("code", "")),
            label=str(data.get("label", "")),
            detail=str(data.get("detail", "")),
            delta=int(data.get("delta", 0)),
        )


@dataclass
class ScanFinding:
    path: str
    display_path: str
    sha256: str | None
    size: int
    file_type: str
    risk_score: int
    risk_level: str
    reasons: list[DetectionReason] = field(default_factory=list)
    scanned_at: str = field(default_factory=utc_now_iso)
    cached: bool = False
    children: list["ScanFinding"] = field(default_factory=list)
    error: str | None = None
    source: str = "file"
    raw_score: int | None = None
    score_adjustments: list[ScoreAdjustment] = field(default_factory=list)
    signature_status: str | None = None
    signer: str | None = None
    file_profile: dict[str, Any] = field(default_factory=dict)
    download_origin: DownloadOriginChain | None = None

    @property
    def is_suspicious(self) -> bool:
        return self.risk_score >= 25 or any(child.is_suspicious for child in self.children)

    @property
    def inspection_limits(self) -> list[str]:
        limits = list(self.file_profile.get("inspection_limits", []))
        if self.error:
            limits.append(f"Read error: {self.error}")
        for reason in self.reasons:
            if (reason.code.startswith("archive_") and reason.code.endswith("_limit")) or reason.code in {
                "archive_unreadable", "archive_unsupported", "archive_encrypted_entry", "archive_depth_limit",
                "archive_path_traversal",
                "script_analysis_limit",
                "pe_analysis_limit", "parser_resource_limit",
            }:
                limits.append(reason.detail)
        for child in self.children:
            limits.extend(f"{child.display_path}: {limit}" for limit in child.inspection_limits)
        return list(dict.fromkeys(limits))

    @property
    def inspection_status(self) -> str:
        if self.error:
            return "unreadable"
        if self.inspection_limits:
            return "partial"
        return "completed" if self.file_profile.get("inspection_recorded") else "unknown"

    @property
    def verdict(self) -> str:
        if self.error:
            return "Could not inspect"
        if self.is_suspicious:
            return "Review; scan limited" if self.inspection_status != "completed" else "Review indicators"
        if self.inspection_status == "partial":
            return "Inspection limited"
        if self.inspection_status == "unknown":
            return "Inspection coverage unknown"
        return "No elevated indicators"

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "display_path": self.display_path,
            "sha256": self.sha256,
            "size": self.size,
            "file_type": self.file_type,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "scanned_at": self.scanned_at,
            "cached": self.cached,
            "children": [child.to_dict() for child in self.children],
            "error": self.error,
            "source": self.source,
            "raw_score": self.raw_score,
            "score_adjustments": [adjustment.to_dict() for adjustment in self.score_adjustments],
            "signature_status": self.signature_status,
            "signer": self.signer,
            "file_profile": self.file_profile,
            "download_origin": self.download_origin.to_dict() if self.download_origin else None,
            "inspection_status": self.inspection_status,
            "inspection_limits": self.inspection_limits,
            "verdict": self.verdict,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanFinding":
        return cls(
            path=str(data.get("path", "")),
            display_path=str(data.get("display_path", data.get("path", ""))),
            sha256=data.get("sha256"),
            size=int(data.get("size", 0)),
            file_type=str(data.get("file_type", "unknown")),
            risk_score=int(data.get("risk_score", 0)),
            risk_level=str(data.get("risk_level", risk_level(int(data.get("risk_score", 0))))),
            reasons=[DetectionReason.from_dict(item) for item in data.get("reasons", [])],
            scanned_at=str(data.get("scanned_at", utc_now_iso())),
            cached=bool(data.get("cached", False)),
            children=[cls.from_dict(item) for item in data.get("children", [])],
            error=data.get("error"),
            source=str(data.get("source", "file")),
            raw_score=int(data["raw_score"]) if data.get("raw_score") is not None else None,
            score_adjustments=[
                ScoreAdjustment.from_dict(item) for item in data.get("score_adjustments", [])
            ],
            signature_status=data.get("signature_status"),
            signer=data.get("signer"),
            file_profile=dict(data.get("file_profile", {})),
            download_origin=(
                DownloadOriginChain.from_dict(data["download_origin"])
                if isinstance(data.get("download_origin"), dict)
                else None
            ),
        )


@dataclass
class ScanSummary:
    roots: list[str]
    findings: list[ScanFinding]
    scanned_count: int
    cached_count: int
    started_at: str
    finished_at: str
    duration_seconds: float
    total_count: int = 0
    cancelled: bool = False
    cancel_reason: str | None = None

    @property
    def suspicious_count(self) -> int:
        return sum(1 for finding in self.findings if finding.is_suspicious)

    @property
    def inspection_counts(self) -> dict[str, int]:
        counts = {name: 0 for name in ("completed", "partial", "unreadable", "unknown")}
        def visit(findings):
            for finding in findings:
                counts[finding.inspection_status] += 1
                visit(finding.children)
        visit(self.findings)
        return counts

    @property
    def coverage_complete(self) -> bool:
        counts = self.inspection_counts
        return not self.cancelled and bool(self.findings) and not any(counts[name] for name in ("partial", "unreadable", "unknown"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "roots": self.roots,
            "inspection_counts": self.inspection_counts,
            "coverage_complete": self.coverage_complete,
            "findings": [finding.to_dict() for finding in self.findings],
            "scanned_count": self.scanned_count,
            "cached_count": self.cached_count,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "suspicious_count": self.suspicious_count,
            "total_count": self.total_count,
            "cancelled": self.cancelled,
            "cancel_reason": self.cancel_reason,
        }


@dataclass
class AuditItem:
    name: str
    location: str
    command: str
    resolved_path: str | None
    exists: bool
    risk_score: int
    risk_level: str
    reasons: list[DetectionReason] = field(default_factory=list)
    signature_status: str | None = None
    signer: str | None = None

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "location": self.location,
            "command": self.command,
            "resolved_path": self.resolved_path,
            "exists": self.exists,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "signature_status": self.signature_status,
            "signer": self.signer,
        }


@dataclass
class ProcessItem:
    pid: int
    name: str
    executable_path: str | None
    risk_score: int
    risk_level: str
    reasons: list[DetectionReason] = field(default_factory=list)
    signature_status: str | None = None
    signer: str | None = None
    parent_pid: int | None = None
    parent_name: str | None = None
    parent_path: str | None = None
    command_line: str | None = None
    process_created_at: str | None = None
    parent_process_created_at: str | None = None
    computer: str | None = None

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "name": self.name,
            "executable_path": self.executable_path,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "signature_status": self.signature_status,
            "signer": self.signer,
            "parent_pid": self.parent_pid,
            "parent_name": self.parent_name,
            "parent_path": self.parent_path,
            "command_line": self.command_line,
            "process_created_at": self.process_created_at,
            "parent_process_created_at": self.parent_process_created_at,
            "computer": self.computer,
        }


@dataclass
class BehaviorFinding:
    category: str
    subject: str
    risk_score: int
    risk_level: str
    reasons: list[DetectionReason] = field(default_factory=list)
    source: str = "local_snapshot"
    detail: str = ""
    observed_at: str = field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "source": self.source,
            "detail": self.detail,
            "observed_at": self.observed_at,
            "metadata": self.metadata,
        }


@dataclass
class NetworkConnection:
    protocol: str
    local_address: str
    local_port: int | None
    remote_address: str
    remote_port: int | None
    state: str
    pid: int | None = None
    process_name: str | None = None
    domain: str | None = None
    first_seen: bool = False
    risk_score: int = 0
    risk_level: str = "Clean"
    reasons: list[DetectionReason] = field(default_factory=list)

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "remote_address": self.remote_address,
            "remote_port": self.remote_port,
            "state": self.state,
            "pid": self.pid,
            "process_name": self.process_name,
            "domain": self.domain,
            "first_seen": self.first_seen,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
        }


@dataclass
class TimelineEvent:
    timestamp: str
    provider: str
    event_id: int | None
    category: str
    subject: str
    detail: str = ""
    risk_score: int = 0
    risk_level: str = "Clean"
    reasons: list[DetectionReason] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def reason_summary(self) -> str:
        if not self.reasons:
            return "No risk reasons"
        return "; ".join(reason.label for reason in self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "provider": self.provider,
            "event_id": self.event_id,
            "category": self.category,
            "subject": self.subject,
            "detail": self.detail,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class ProtectionControlEvent:
    control: str
    mode: str
    event_id: int
    timestamp: str
    provider: str
    source: str
    process_path: str | None = None
    target: str | None = None
    rule_id: str | None = None
    message: str = ""
    summary: str = ""
    raw_event_reference: dict[str, Any] = field(default_factory=dict)
    confidence: str = "high"
    severity: str = "Low"
    risk_score: int = 0
    parse_warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control": self.control,
            "mode": self.mode,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "provider": self.provider,
            "source": self.source,
            "process_path": self.process_path,
            "target": self.target,
            "resource": self.target,
            "rule_id": self.rule_id,
            "message": self.message,
            "summary": self.summary,
            "raw_event_reference": dict(self.raw_event_reference),
            "confidence": self.confidence,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "parse_warnings": list(self.parse_warnings),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProtectionControlEvent":
        score = _model_int(data.get("risk_score"), 0)
        return cls(
            control=str(data.get("control", "")),
            mode=str(data.get("mode", "")),
            event_id=_model_int(data.get("event_id"), 0),
            timestamp=str(data.get("timestamp", "")),
            provider=str(data.get("provider", "")),
            source=str(data.get("source", "")),
            process_path=_optional_model_text(data.get("process_path")),
            target=_optional_model_text(data.get("target", data.get("resource"))),
            rule_id=_optional_model_text(data.get("rule_id")),
            message=str(data.get("message", "")),
            summary=str(data.get("summary", "")),
            raw_event_reference=(
                dict(data.get("raw_event_reference", {}))
                if isinstance(data.get("raw_event_reference", {}), dict)
                else {}
            ),
            confidence=str(data.get("confidence", "high")),
            severity=str(data.get("severity", risk_level(score))),
            risk_score=score,
            parse_warnings=_model_string_list(data.get("parse_warnings")),
            metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata", {}), dict) else {},
        )


@dataclass
class BehaviorSummary:
    findings: list[BehaviorFinding] = field(default_factory=list)
    network_connections: list[NetworkConnection] = field(default_factory=list)
    timeline_events: list[TimelineEvent] = field(default_factory=list)
    provider_status: dict[str, str] = field(default_factory=dict)
    generated_at: str = field(default_factory=utc_now_iso)
    protection_events: list[ProtectionControlEvent] = field(default_factory=list)

    @property
    def suspicious_count(self) -> int:
        finding_count = sum(1 for finding in self.findings if finding.risk_score >= 25)
        network_count = sum(1 for connection in self.network_connections if connection.risk_score >= 25)
        timeline_count = sum(1 for event in self.timeline_events if event.risk_score >= 25)
        return finding_count + network_count + timeline_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "suspicious_count": self.suspicious_count,
            "findings": [finding.to_dict() for finding in self.findings],
            "network_connections": [connection.to_dict() for connection in self.network_connections],
            "timeline_events": [event.to_dict() for event in self.timeline_events],
            "protection_events": [event.to_dict() for event in self.protection_events],
            "provider_status": self.provider_status,
        }


def _optional_model_text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _model_int(value: object, default: int = 0) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _model_string_list(value: object) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    if value in (None, ""):
        return []
    return [str(value)]
