from __future__ import annotations

import html
import functools
import inspect
import json
from pathlib import Path
from typing import Any, Iterable

from .defender_events import protection_events_from_timeline
from .models import (
    AuditItem,
    BehaviorFinding,
    BehaviorSummary,
    DownloadOriginChain,
    NetworkConnection,
    ProcessItem,
    ProtectionControlEvent,
    ScanFinding,
    ScanSummary,
    TimelineEvent,
    utc_now_iso,
)
from .safe_io import safe_write_text
from .file_safety import validate_output
from .paths import app_data_dir
from .redaction import redact
from .usn_journal import UsnChangeRecord, UsnJournalDelta


PROTECTION_CONTROL_EXPLANATIONS = {
    "ASR": "Attack Surface Reduction records blocked or audited behavior covered by a configured ASR rule.",
    "ControlledFolderAccess": "Controlled Folder Access records attempts to modify protected folders or files.",
    "NetworkProtection": "Network Protection records audited or blocked connections to destinations evaluated by Defender.",
    "DefenderConfig": "Defender configuration events record a setting change; the change can be expected administration and needs context.",
}
PROTECTION_EVENT_LIMITATION = (
    "Defender Operational events are local evidence, not full attribution. A block, audit, or configuration change should be "
    "reviewed with process, file, user, policy, and surrounding timeline context; it does not by itself confirm malware."
)
USN_CHANGE_LIMITATION = (
    "USN Change Journal records show that NTFS observed a file-system change. They do not identify the process or user that caused it, "
    "may lack a resolvable full path, and can contain evidence gaps after journal truncation or replacement."
)
DOWNLOAD_ORIGIN_LIMITATION = (
    "Zone.Identifier and archive ancestry are provenance clues, not proof of who downloaded, extracted, or executed a file. "
    "Metadata can be absent, removed, or lost across filesystems and extraction tools. IronShield does not contact recorded URLs "
    "and does not retain URL credentials, query strings, or fragments."
)


def _shareable_export(function):
    @functools.wraps(function)
    def export(*args, redact_sensitive=True, **kwargs):
        values = inspect.signature(function).bind(*args, **kwargs)
        summary = values.arguments.get("summary")
        validate_output(values.arguments["path"], summary.roots if summary else (), protected_root=app_data_dir())
        if redact_sensitive:
            for name, value in list(values.arguments.items()):
                if name != "path":
                    values.arguments[name] = redact(value)
        return function(*values.args, **values.kwargs)
    return export


@_shareable_export
def export_json(
    path: Path,
    summary: ScanSummary | None = None,
    startup_items: list[AuditItem] | None = None,
    processes: list[ProcessItem] | None = None,
    behavior: BehaviorSummary | None = None,
    usn_delta: UsnJournalDelta | None = None,
    posture_snapshot: object | None = None,
    posture_changes: Iterable[object] | None = None,
    change_diary: object | None = None,
) -> Path:
    payload = _payload(
        summary,
        startup_items,
        processes,
        behavior,
        usn_delta,
        posture_snapshot,
        posture_changes,
        change_diary,
    )
    safe_write_text(path, json.dumps(payload, indent=2))
    return path


@_shareable_export
def export_markdown(
    path: Path,
    summary: ScanSummary | None = None,
    startup_items: list[AuditItem] | None = None,
    processes: list[ProcessItem] | None = None,
    behavior: BehaviorSummary | None = None,
    usn_delta: UsnJournalDelta | None = None,
    posture_snapshot: object | None = None,
    posture_changes: Iterable[object] | None = None,
    change_diary: object | None = None,
) -> Path:
    lines = ["# IronShield Security Report", "", f"Generated: {utc_now_iso()}", ""]
    if summary:
        lines.extend(
            [
                "## File Scan",
                "",
                f"- Roots: {', '.join(summary.roots)}",
                f"- Files scanned: {summary.scanned_count}",
                f"- Cache hits: {summary.cached_count}",
                f"- Suspicious items: {summary.suspicious_count}",
                "",
            ]
        )
        lines.extend(_markdown_findings(summary.findings))
        lines.extend(["## Download Origin Chains", ""])
        lines.extend(_markdown_download_origins(_download_origin_chains(summary)))
    if startup_items is not None:
        lines.extend(["## Startup Apps", ""])
        lines.extend(_markdown_audit_items(startup_items))
    if processes is not None:
        lines.extend(["## Process Snapshot", ""])
        lines.extend(_markdown_processes(processes))
    if behavior is not None:
        lines.extend(["## Behavior and Network", ""])
        lines.extend(_markdown_behavior(behavior))
        lines.extend(["## Defender Controls", ""])
        lines.extend(_markdown_protection_events(_protection_events(behavior)))
    if usn_delta is not None:
        lines.extend(["## File Change Journal", ""])
        lines.extend(_markdown_usn_delta(usn_delta))
    if posture_snapshot is not None:
        lines.extend(_markdown_posture(posture_snapshot, posture_changes or ()))
    if change_diary is not None:
        lines.extend(_markdown_change_diary(change_diary))
    safe_write_text(path, "\n".join(lines).rstrip() + "\n")
    return path


@_shareable_export
def export_html(
    path: Path,
    summary: ScanSummary | None = None,
    startup_items: list[AuditItem] | None = None,
    processes: list[ProcessItem] | None = None,
    behavior: BehaviorSummary | None = None,
    usn_delta: UsnJournalDelta | None = None,
    posture_snapshot: object | None = None,
    posture_changes: Iterable[object] | None = None,
    change_diary: object | None = None,
) -> Path:
    body: list[str] = [
        "<!doctype html>",
        "<html lang=\"en\">",
        "<head>",
        "<meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        "<title>IronShield Security Report</title>",
        "<style>",
        "body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f6f7f9;color:#17202a}",
        "header{background:#17202a;color:white;padding:28px 36px}",
        "main{padding:28px 36px;max-width:1180px;margin:auto}",
        "section{margin:0 0 28px 0}",
        "table{border-collapse:collapse;width:100%;background:white;border:1px solid #d8dee6}",
        "th,td{text-align:left;padding:10px;border-bottom:1px solid #e7ebf0;vertical-align:top}",
        "th{background:#eef2f6}",
        ".Critical{color:#6f1d8f;font-weight:800}.High{color:#9b1c1c;font-weight:700}.Medium{color:#9a5b00;font-weight:700}.Low{color:#1b5f8f}.Clean{color:#286140}",
        "code{white-space:pre-wrap;word-break:break-word}",
        "</style>",
        "</head>",
        "<body>",
        "<header><h1>IronShield Security Report</h1><p>Generated: "
        + html.escape(utc_now_iso())
        + "</p></header>",
        "<main>",
    ]
    if summary:
        body.extend(
            [
                "<section><h2>File Scan</h2>",
                "<table><tr><th>Roots</th><th>Files Scanned</th><th>Cache Hits</th><th>Suspicious Items</th></tr>",
                "<tr><td>"
                + html.escape(", ".join(summary.roots))
                + "</td><td>"
                + str(summary.scanned_count)
                + "</td><td>"
                + str(summary.cached_count)
                + "</td><td>"
                + str(summary.suspicious_count)
                + "</td></tr></table></section>",
                "<section><h2>Detections</h2>",
                _html_findings_table(summary.findings),
                "</section>",
                "<section><h2>Download Origin Chains</h2>",
                _html_download_origins(_download_origin_chains(summary)),
                "</section>",
            ]
        )
    if startup_items is not None:
        body.extend(["<section><h2>Startup Apps</h2>", _html_audit_table(startup_items), "</section>"])
    if processes is not None:
        body.extend(["<section><h2>Process Snapshot</h2>", _html_process_table(processes), "</section>"])
    if behavior is not None:
        body.extend(["<section><h2>Behavior and Network</h2>", _html_behavior(behavior), "</section>"])
        body.extend(
            [
                "<section><h2>Defender Controls</h2>",
                _html_protection_events(_protection_events(behavior)),
                "</section>",
            ]
        )
    if usn_delta is not None:
        body.extend(["<section><h2>File Change Journal</h2>", _html_usn_delta(usn_delta), "</section>"])
    if posture_snapshot is not None:
        body.extend(["<section><h2>Security Posture</h2>", _html_posture(posture_snapshot, posture_changes or ()), "</section>"])
    if change_diary is not None:
        body.extend(["<section><h2>Security Change Diary</h2>", _html_change_diary(change_diary), "</section>"])
    body.extend(["</main>", "</body>", "</html>"])
    safe_write_text(path, "\n".join(body))
    return path


def _payload(
    summary: ScanSummary | None,
    startup_items: list[AuditItem] | None,
    processes: list[ProcessItem] | None,
    behavior: BehaviorSummary | None,
    usn_delta: UsnJournalDelta | None,
    posture_snapshot: object | None = None,
    posture_changes: Iterable[object] | None = None,
    change_diary: object | None = None,
) -> dict:
    return {
        "schema": "ironshield.report.v1",
        "generated_at": utc_now_iso(),
        "scan": summary.to_dict() if summary else None,
        "download_origin_chains": _download_origin_payload(_download_origin_chains(summary)) if summary else None,
        "startup_items": [item.to_dict() for item in startup_items] if startup_items is not None else None,
        "processes": [item.to_dict() for item in processes] if processes is not None else None,
        "behavior": behavior.to_dict() if behavior else None,
        "protection_events": _protection_events_payload(_protection_events(behavior)) if behavior else None,
        "file_change_journal": usn_delta.to_dict() if usn_delta else None,
        "security_posture": {
            "snapshot": _object_dict(posture_snapshot),
            "changes": [_object_dict(change) for change in (posture_changes or ())],
        } if posture_snapshot is not None else None,
        "security_change_diary": _object_dict(change_diary) if change_diary is not None else None,
    }


def _object_dict(value: object) -> dict[str, Any]:
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        result = to_dict()
        return dict(result) if isinstance(result, dict) else {"value": str(result)}
    return dict(value) if isinstance(value, dict) else {"value": str(value)}


def _posture_field(value: object, name: str, default: Any = "") -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _posture_enum(value: object) -> str:
    return str(getattr(value, "value", value))


def _markdown_posture(snapshot: object, changes: Iterable[object]) -> list[str]:
    values = list(changes)
    lines = [
        "## Security Posture",
        "",
        f"- Snapshot: `{_md_cell(str(_posture_field(snapshot, 'snapshot_id')))}`",
        f"- Collected: {_md_cell(str(_posture_field(snapshot, 'collected_at')))}",
        f"- Score: {_posture_field(snapshot, 'score', 0)}",
        f"- Coverage: {_posture_field(snapshot, 'coverage_percent', 0)}%",
        f"- Collection state: {'Cancelled partial' if _posture_field(snapshot, 'cancelled', False) else ('Complete' if _posture_field(snapshot, 'complete', True) else 'Partial')}",
        "",
        "| Time | Severity | Direction | Component | Change | Recommended action |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for change in values:
        lines.append(
            f"| {_md_cell(str(_posture_field(change, 'detected_at')))} | "
            f"{_md_cell(_posture_enum(_posture_field(change, 'severity')))} | "
            f"{_md_cell(_posture_enum(_posture_field(change, 'direction')))} | "
            f"{_md_cell(str(_posture_field(change, 'component')))} | "
            f"{_md_cell(str(_posture_field(change, 'name', _posture_field(change, 'setting_id'))))} | "
            f"{_md_cell(str(_posture_field(change, 'recommended_action')))} |"
        )
    if not values:
        lines.append("|  | Informational | Neutral |  | No posture changes recorded |  |")
    lines.append("")
    return lines


def _html_posture(snapshot: object, changes: Iterable[object]) -> str:
    values = list(changes)
    rows = []
    for change in values:
        severity = _posture_enum(_posture_field(change, "severity"))
        rows.append(
            "<tr><td>" + html.escape(str(_posture_field(change, "detected_at"))) + "</td>"
            "<td class=\"" + html.escape(severity) + "\">" + html.escape(severity) + "</td>"
            "<td>" + html.escape(_posture_enum(_posture_field(change, "direction"))) + "</td>"
            "<td>" + html.escape(str(_posture_field(change, "component"))) + "</td>"
            "<td>" + html.escape(str(_posture_field(change, "name", _posture_field(change, "setting_id")))) + "</td>"
            "<td>" + html.escape(str(_posture_field(change, "recommended_action"))) + "</td></tr>"
        )
    if not rows:
        rows.append("<tr><td colspan=\"6\">No posture changes recorded.</td></tr>")
    state = "Cancelled partial" if _posture_field(snapshot, "cancelled", False) else (
        "Complete" if _posture_field(snapshot, "complete", True) else "Partial"
    )
    return (
        "<p><strong>Snapshot:</strong> <code>" + html.escape(str(_posture_field(snapshot, "snapshot_id"))) + "</code>"
        " &nbsp; <strong>Score:</strong> " + html.escape(str(_posture_field(snapshot, "score", 0))) +
        " &nbsp; <strong>Coverage:</strong> " + html.escape(str(_posture_field(snapshot, "coverage_percent", 0))) + "%"
        " &nbsp; <strong>State:</strong> " + html.escape(state) + "</p>"
        "<table><tr><th>Time</th><th>Severity</th><th>Direction</th><th>Component</th><th>Change</th><th>Recommended action</th></tr>"
        + "".join(rows) + "</table>"
    )


def _markdown_change_diary(diary: object) -> list[str]:
    items = list(_posture_field(diary, "items", ()) or ())
    limitations = [
        str(value)
        for value in (_posture_field(diary, "comparison_limitations", ()) or ())
        if str(value)
    ]
    baseline_available = bool(_posture_field(diary, "baseline_available", False))
    lines = [
        "## Security Change Diary",
        "",
        f"- Current observation: {_md_cell(str(_posture_field(diary, 'current_observed_at')))}",
        (
            f"- Compared with: {_md_cell(str(_posture_field(diary, 'baseline_observed_at')))}"
            if baseline_available
            else "- Compared with: No prior completed, validated Guided Check is available yet."
        ),
        "",
    ]
    for limitation in limitations:
        lines.append(f"- Comparison limitation: {_md_cell(limitation)}")
    if limitations:
        lines.append("")
    if not items:
        lines.extend(["No notable comparable changes were recorded.", ""])
        return lines
    for item in items:
        category = _posture_enum(_posture_field(item, "category", "Worth Reviewing"))
        title = str(_posture_field(item, "title", "Observed security change"))
        item_limitations = "; ".join(
            str(value)
            for value in (_posture_field(item, "limitations", ()) or ())
            if str(value)
        ) or "None recorded"
        lines.extend(
            [
                f"### {_md_cell(category)}: {_md_cell(title)}",
                "",
                f"- What changed: {_md_cell(str(_posture_field(item, 'summary')))}",
                f"- Why this matters: {_md_cell(str(_posture_field(item, 'why_this_matters')))}",
                f"- Observed: {_md_cell(str(_posture_field(item, 'observed_at')))}",
                f"- Evidence source: {_md_cell(str(_posture_field(item, 'evidence_source')))}",
                f"- Evidence strength: {_md_cell(str(_posture_field(item, 'evidence_strength')))}",
                f"- Coverage/comparability limits: {_md_cell(item_limitations)}",
                f"- Safe next step: {_md_cell(str(_posture_field(item, 'recommended_action')))}",
                f"- Action boundary: {_md_cell(str(_posture_field(item, 'action_boundary')))}",
                "",
            ]
        )
    return lines


def _html_change_diary(diary: object) -> str:
    items = list(_posture_field(diary, "items", ()) or ())
    limitations = [
        str(value)
        for value in (_posture_field(diary, "comparison_limitations", ()) or ())
        if str(value)
    ]
    baseline_available = bool(_posture_field(diary, "baseline_available", False))
    baseline_text = (
        str(_posture_field(diary, "baseline_observed_at"))
        if baseline_available
        else "No prior completed, validated Guided Check is available yet."
    )
    rows: list[str] = []
    for item in items:
        category = _posture_enum(_posture_field(item, "category", "Worth Reviewing"))
        item_limitations = "; ".join(
            str(value)
            for value in (_posture_field(item, "limitations", ()) or ())
            if str(value)
        ) or "None recorded"
        next_step = str(_posture_field(item, "recommended_action"))
        boundary = str(_posture_field(item, "action_boundary"))
        rows.append(
            "<tr><td>" + html.escape(category) + "</td>"
            "<td><strong>" + html.escape(str(_posture_field(item, "title"))) + "</strong><br>"
            + html.escape(str(_posture_field(item, "summary"))) + "</td>"
            "<td>" + html.escape(str(_posture_field(item, "why_this_matters"))) + "</td>"
            "<td>" + html.escape(str(_posture_field(item, "observed_at"))) + "</td>"
            "<td>" + html.escape(str(_posture_field(item, "evidence_source"))) + "<br><small>"
            + html.escape(str(_posture_field(item, "evidence_strength"))) + "</small></td>"
            "<td>" + html.escape(item_limitations) + "</td>"
            "<td>" + html.escape(next_step) + "<br><small>" + html.escape(boundary) + "</small></td></tr>"
        )
    if not rows:
        rows.append("<tr><td colspan=\"7\">No notable comparable changes were recorded.</td></tr>")
    limitation_html = "".join(
        "<li><strong>Comparison limitation:</strong> " + html.escape(value) + "</li>"
        for value in limitations
    )
    return (
        "<p><strong>Current observation:</strong> "
        + html.escape(str(_posture_field(diary, "current_observed_at")))
        + " &nbsp; <strong>Compared with:</strong> " + html.escape(baseline_text) + "</p>"
        + ("<ul>" + limitation_html + "</ul>" if limitations else "")
        + "<table><tr><th>Category</th><th>Change</th><th>Why it matters</th><th>Observed</th>"
        "<th>Evidence</th><th>Limitations</th><th>Safe next step</th></tr>"
        + "".join(rows)
        + "</table>"
    )


def _flatten_findings(findings: Iterable[ScanFinding]) -> list[ScanFinding]:
    flattened: list[ScanFinding] = []
    for finding in findings:
        flattened.append(finding)
        flattened.extend(_flatten_findings(finding.children))
    return flattened


def _markdown_findings(findings: list[ScanFinding]) -> list[str]:
    lines = [
        "| Risk | Score | Raw | Path | Adjustments | Signature | Reasons | SHA-256 |",
        "| --- | ---: | ---: | --- | --- | --- | --- | --- |",
    ]
    for finding in _flatten_findings(findings):
        reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in finding.reasons) or "No risk reasons"
        reasons += "; " + finding.verdict
        if finding.inspection_limits:
            reasons += "; Inspection limits: " + "; ".join(finding.inspection_limits)
        raw_score = finding.raw_score if finding.raw_score is not None else finding.risk_score
        lines.append(
            f"| {_md_cell(finding.risk_level)} | {finding.risk_score} | {raw_score} | `{_md_cell(finding.display_path)}` | "
            f"{_md_cell(_finding_adjustments_text(finding))} | {_md_cell(_finding_signature_text(finding))} | "
            f"{_md_cell(reasons)} | `{_md_cell(finding.sha256 or '')}` |"
        )
    lines.append("")
    return lines


def _markdown_audit_items(items: list[AuditItem]) -> list[str]:
    lines = ["| Risk | Score | Name | Location | Command | Reasons |", "| --- | ---: | --- | --- | --- | --- |"]
    for item in items:
        reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in item.reasons) or "No risk reasons"
        lines.append(
            f"| {_md_cell(item.risk_level)} | {item.risk_score} | {_md_cell(item.name)} | {_md_cell(item.location)} | `{_md_cell(item.command)}` | {_md_cell(reasons)} |"
        )
    lines.append("")
    return lines


def _markdown_processes(items: list[ProcessItem]) -> list[str]:
    lines = ["| Risk | Score | PID | Name | Path | Parent | Reasons |", "| --- | ---: | ---: | --- | --- | --- | --- |"]
    for item in items:
        reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in item.reasons) or "No risk reasons"
        parent = item.parent_name or ""
        lines.append(
            f"| {_md_cell(item.risk_level)} | {item.risk_score} | {item.pid} | {_md_cell(item.name)} | `{_md_cell(item.executable_path or '')}` | {_md_cell(parent)} | {_md_cell(reasons)} |"
        )
    lines.append("")
    return lines


def _markdown_behavior(summary: BehaviorSummary) -> list[str]:
    lines = [
        f"- Suspicious behavior/network items: {summary.suspicious_count}",
        "",
        "| Risk | Score | Category | Subject | Reasons |",
        "| --- | ---: | --- | --- | --- |",
    ]
    for finding in summary.findings:
        lines.append(_markdown_behavior_row(finding))
    if not summary.findings:
        lines.append("| Clean | 0 | Behavior | No behavior findings | No risk reasons |")
    lines.extend(["", "| Risk | Score | Protocol | Remote | Process | Reasons |", "| --- | ---: | --- | --- | --- | --- |"])
    for connection in summary.network_connections:
        lines.append(_markdown_network_row(connection))
    if not summary.network_connections:
        lines.append("| Clean | 0 | TCP | No outbound endpoints |  | No risk reasons |")
    lines.extend(["", "| Risk | Score | Time | Category | Subject | Reasons |", "| --- | ---: | --- | --- | --- | --- |"])
    for event in summary.timeline_events:
        lines.append(_markdown_timeline_row(event))
    if not summary.timeline_events:
        lines.append("| Clean | 0 |  | Timeline | No event-log timeline entries | No risk reasons |")
    if summary.provider_status:
        lines.extend(["", "| Provider | Status |", "| --- | --- |"])
        for name, status in summary.provider_status.items():
            lines.append(f"| {_md_cell(name)} | {_md_cell(status)} |")
    lines.append("")
    return lines


def _markdown_behavior_row(finding: BehaviorFinding) -> str:
    reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in finding.reasons) or "No risk reasons"
    return (
        f"| {_md_cell(finding.risk_level)} | {finding.risk_score} | {_md_cell(finding.category)} | "
        f"{_md_cell(finding.subject)} | {_md_cell(reasons)} |"
    )


def _markdown_network_row(connection: NetworkConnection) -> str:
    reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in connection.reasons) or "No risk reasons"
    remote = f"{connection.remote_address}:{connection.remote_port or ''}"
    return (
        f"| {_md_cell(connection.risk_level)} | {connection.risk_score} | {_md_cell(connection.protocol)} | "
        f"{_md_cell(remote)} | {_md_cell(connection.process_name or '')} | {_md_cell(reasons)} |"
    )


def _markdown_timeline_row(event: TimelineEvent) -> str:
    reasons = "; ".join(f"{reason.label}: {reason.detail}" for reason in event.reasons) or "No risk reasons"
    return (
        f"| {_md_cell(event.risk_level)} | {event.risk_score} | {_md_cell(event.timestamp)} | {_md_cell(event.category)} | "
        f"{_md_cell(event.subject)} | {_md_cell(reasons)} |"
    )


def _markdown_protection_events(events: list[ProtectionControlEvent]) -> list[str]:
    lines = [
        "| Control | What the event means |",
        "| --- | --- |",
    ]
    for control, explanation in PROTECTION_CONTROL_EXPLANATIONS.items():
        lines.append(f"| {_md_cell(_control_label(control))} | {_md_cell(explanation)} |")
    lines.append("")
    if not events:
        lines.extend(
            [
                "No supported Defender control events were collected in this report.",
                "",
                f"**Limitations:** {PROTECTION_EVENT_LIMITATION}",
                "",
            ]
        )
        return lines

    for (control, severity), grouped_events in _group_protection_events(events):
        lines.extend(
            [
                f"### {_control_label(control)} / {severity}",
                "",
                "| Time | Mode | Summary | Process | Target / Resource | Rule ID | Confidence | Parse warnings |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for event in grouped_events:
            lines.append(
                f"| {_md_cell(event.timestamp or 'Unknown')} | {_md_cell(event.mode)} | {_md_cell(event.summary)} | "
                f"`{_md_cell(event.process_path or '')}` | `{_md_cell(event.target or '')}` | {_md_cell(event.rule_id or '')} | "
                f"{_md_cell(event.confidence)} | {_md_cell('; '.join(event.parse_warnings))} |"
            )
        lines.append("")
    lines.extend([f"**Limitations:** {PROTECTION_EVENT_LIMITATION}", ""])
    return lines


def _markdown_usn_delta(delta: UsnJournalDelta) -> list[str]:
    lines = [
        f"- Volume: {_md_cell(delta.volume)}",
        f"- Status: {_md_cell(delta.status)}",
        f"- Cursor: {delta.start_usn} -> {delta.next_usn}",
        f"- Records: {len(delta.records)}",
        f"- More records remain: {'Yes' if delta.truncated else 'No'}",
        "",
        "| Time | Change | Path / Name | Reasons | Confidence | Parse warnings |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for record in _sorted_usn_records(delta.records):
        lines.append(
            f"| {_md_cell(record.timestamp or 'Unknown')} | {_md_cell(record.change_type.replace('_', ' '))} | "
            f"`{_md_cell(record.path or record.file_name or record.file_reference_number)}` | "
            f"{_md_cell(', '.join(record.reason_flags))} | {_md_cell(record.confidence)} | "
            f"{_md_cell('; '.join(record.parse_warnings))} |"
        )
    if not delta.records:
        lines.append("|  |  | No matching file changes |  |  |  |")
    if delta.parse_warnings:
        lines.extend(["", "Collection warnings: " + _md_cell("; ".join(delta.parse_warnings))])
    lines.extend(["", f"**Limitations:** {USN_CHANGE_LIMITATION}", ""])
    return lines


def _markdown_download_origins(chains: list[DownloadOriginChain]) -> list[str]:
    lines = [
        "IronShield reads local Windows origin metadata and archive relationships only; recorded URLs are never contacted.",
        "",
        "| Risk | File / Archive member | Zone | Source host | Referrer host | Storage context | Archive ancestry | Confidence | Warnings |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for chain in _sorted_download_origins(chains):
        ancestry = " -> ".join(chain.archive_ancestors)
        lines.append(
            f"| {_md_cell(chain.severity)} ({chain.risk_score}) | `{_md_cell(chain.subject_path)}` | "
            f"{_md_cell(_zone_display(chain))} | {_md_cell(chain.origin_host or '')} | "
            f"{_md_cell(chain.referrer_host or '')} | {_md_cell(chain.path_context or '')} | "
            f"`{_md_cell(ancestry)}` | {_md_cell(chain.confidence)} | {_md_cell('; '.join(chain.parse_warnings))} |"
        )
    if not chains:
        lines.append("| Clean (0) | No readable download-origin metadata |  |  |  |  |  |  |  |")
    lines.extend(["", f"**Limitations:** {DOWNLOAD_ORIGIN_LIMITATION}", ""])
    return lines


def _html_findings_table(findings: list[ScanFinding]) -> str:
    rows = [
        "<table><tr><th>Risk</th><th>Score</th><th>Raw</th><th>Path</th><th>Adjustments</th><th>Signature</th><th>Reasons</th><th>SHA-256</th></tr>"
    ]
    for finding in _flatten_findings(findings):
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in finding.reasons
        ) or "No risk reasons"
        reasons += "<br>" + html.escape(finding.verdict)
        if finding.inspection_limits:
            reasons += "<br>Inspection limits: " + html.escape("; ".join(finding.inspection_limits))
        adjustments = html.escape(_finding_adjustments_text(finding))
        signature = html.escape(_finding_signature_text(finding))
        raw_score = finding.raw_score if finding.raw_score is not None else finding.risk_score
        rows.append(
            "<tr><td class=\""
            + html.escape(finding.risk_level)
            + "\">"
            + html.escape(finding.risk_level)
            + "</td><td>"
            + str(finding.risk_score)
            + "</td><td>"
            + str(raw_score)
            + "</td><td><code>"
            + html.escape(finding.display_path)
            + "</code></td><td>"
            + adjustments
            + "</td><td>"
            + signature
            + "</td><td>"
            + reasons
            + "</td><td><code>"
            + html.escape(finding.sha256 or "")
            + "</code></td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_audit_table(items: list[AuditItem]) -> str:
    rows = ["<table><tr><th>Risk</th><th>Score</th><th>Name</th><th>Location</th><th>Command</th><th>Reasons</th></tr>"]
    for item in items:
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in item.reasons
        ) or "No risk reasons"
        rows.append(
            f"<tr><td class=\"{html.escape(item.risk_level)}\">{html.escape(item.risk_level)}</td>"
            f"<td>{item.risk_score}</td><td>{html.escape(item.name)}</td><td>{html.escape(item.location)}</td>"
            f"<td><code>{html.escape(item.command)}</code></td><td>{reasons}</td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_process_table(items: list[ProcessItem]) -> str:
    rows = ["<table><tr><th>Risk</th><th>Score</th><th>PID</th><th>Name</th><th>Path</th><th>Parent</th><th>Reasons</th></tr>"]
    for item in items:
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in item.reasons
        ) or "No risk reasons"
        rows.append(
            f"<tr><td class=\"{html.escape(item.risk_level)}\">{html.escape(item.risk_level)}</td>"
            f"<td>{item.risk_score}</td><td>{item.pid}</td><td>{html.escape(item.name)}</td>"
            f"<td><code>{html.escape(item.executable_path or '')}</code></td>"
            f"<td>{html.escape(item.parent_name or '')}</td><td>{reasons}</td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_behavior(summary: BehaviorSummary) -> str:
    parts = [
        "<p>Suspicious behavior/network items: " + str(summary.suspicious_count) + "</p>",
        "<h3>Behavior Findings</h3>",
    ]
    parts.append(_html_behavior_table(summary.findings))
    parts.append("<h3>Network Snapshot</h3>")
    parts.append(_html_network_table(summary.network_connections))
    parts.append("<h3>Event Timeline</h3>")
    parts.append(_html_timeline_table(summary.timeline_events))
    if summary.provider_status:
        parts.append("<h3>Provider Status</h3>")
        rows = ["<table><tr><th>Provider</th><th>Status</th></tr>"]
        for name, status in summary.provider_status.items():
            rows.append(f"<tr><td>{html.escape(name)}</td><td>{html.escape(status)}</td></tr>")
        rows.append("</table>")
        parts.append("\n".join(rows))
    return "\n".join(parts)


def _html_behavior_table(items: list[BehaviorFinding]) -> str:
    rows = ["<table><tr><th>Risk</th><th>Score</th><th>Category</th><th>Subject</th><th>Reasons</th></tr>"]
    if not items:
        rows.append("<tr><td class=\"Clean\">Clean</td><td>0</td><td>Behavior</td><td>No behavior findings</td><td>No risk reasons</td></tr>")
    for item in items:
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in item.reasons
        ) or "No risk reasons"
        rows.append(
            f"<tr><td class=\"{html.escape(item.risk_level)}\">{html.escape(item.risk_level)}</td>"
            f"<td>{item.risk_score}</td><td>{html.escape(item.category)}</td><td>{html.escape(item.subject)}</td><td>{reasons}</td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_network_table(items: list[NetworkConnection]) -> str:
    rows = ["<table><tr><th>Risk</th><th>Score</th><th>Protocol</th><th>Remote</th><th>Process</th><th>Reasons</th></tr>"]
    if not items:
        rows.append("<tr><td class=\"Clean\">Clean</td><td>0</td><td>TCP</td><td>No outbound endpoints</td><td></td><td>No risk reasons</td></tr>")
    for item in items:
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in item.reasons
        ) or "No risk reasons"
        remote = f"{item.remote_address}:{item.remote_port or ''}"
        rows.append(
            f"<tr><td class=\"{html.escape(item.risk_level)}\">{html.escape(item.risk_level)}</td>"
            f"<td>{item.risk_score}</td><td>{html.escape(item.protocol)}</td><td><code>{html.escape(remote)}</code></td>"
            f"<td>{html.escape(item.process_name or '')}</td><td>{reasons}</td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_timeline_table(items: list[TimelineEvent]) -> str:
    rows = ["<table><tr><th>Risk</th><th>Score</th><th>Time</th><th>Provider</th><th>Category</th><th>Subject</th><th>Reasons</th></tr>"]
    if not items:
        rows.append("<tr><td class=\"Clean\">Clean</td><td>0</td><td></td><td></td><td>Timeline</td><td>No event-log timeline entries</td><td>No risk reasons</td></tr>")
    for item in items:
        reasons = "<br>".join(
            f"<strong>{html.escape(reason.label)}</strong>: {html.escape(reason.detail)}" for reason in item.reasons
        ) or "No risk reasons"
        rows.append(
            f"<tr><td class=\"{html.escape(item.risk_level)}\">{html.escape(item.risk_level)}</td>"
            f"<td>{item.risk_score}</td><td>{html.escape(item.timestamp)}</td><td>{html.escape(item.provider)}</td>"
            f"<td>{html.escape(item.category)}</td><td>{html.escape(item.subject)}</td><td>{reasons}</td></tr>"
        )
    rows.append("</table>")
    return "\n".join(rows)


def _html_protection_events(events: list[ProtectionControlEvent]) -> str:
    parts = [
        "<table><tr><th>Control</th><th>What the event means</th></tr>",
    ]
    for control, explanation in PROTECTION_CONTROL_EXPLANATIONS.items():
        parts.append(
            f"<tr><td>{html.escape(_control_label(control))}</td><td>{html.escape(explanation)}</td></tr>"
        )
    parts.append("</table>")
    if not events:
        parts.append("<p>No supported Defender control events were collected in this report.</p>")
    else:
        for (control, severity), grouped_events in _group_protection_events(events):
            parts.append(f"<h3>{html.escape(_control_label(control))} / {html.escape(severity)}</h3>")
            parts.append(
                "<table><tr><th>Time</th><th>Mode</th><th>Summary</th><th>Process</th>"
                "<th>Target / Resource</th><th>Rule ID</th><th>Confidence</th><th>Parse warnings</th></tr>"
            )
            for event in grouped_events:
                parts.append(
                    "<tr>"
                    f"<td>{html.escape(event.timestamp or 'Unknown')}</td><td>{html.escape(event.mode)}</td>"
                    f"<td>{html.escape(event.summary)}</td><td><code>{html.escape(event.process_path or '')}</code></td>"
                    f"<td><code>{html.escape(event.target or '')}</code></td><td>{html.escape(event.rule_id or '')}</td>"
                    f"<td>{html.escape(event.confidence)}</td><td>{html.escape('; '.join(event.parse_warnings))}</td>"
                    "</tr>"
                )
            parts.append("</table>")
    parts.append(f"<p><strong>Limitations:</strong> {html.escape(PROTECTION_EVENT_LIMITATION)}</p>")
    return "\n".join(parts)


def _html_usn_delta(delta: UsnJournalDelta) -> str:
    parts = [
        f"<p>Volume: <strong>{html.escape(delta.volume)}</strong> | Status: {html.escape(delta.status)} | "
        f"Cursor: {delta.start_usn} &rarr; {delta.next_usn} | Records: {len(delta.records)} | "
        f"More records remain: {'Yes' if delta.truncated else 'No'}</p>",
        "<table><tr><th>Time</th><th>Change</th><th>Path / Name</th><th>Reasons</th><th>Confidence</th><th>Parse warnings</th></tr>",
    ]
    for record in _sorted_usn_records(delta.records):
        parts.append(
            "<tr>"
            f"<td>{html.escape(record.timestamp or 'Unknown')}</td>"
            f"<td>{html.escape(record.change_type.replace('_', ' '))}</td>"
            f"<td><code>{html.escape(record.path or record.file_name or record.file_reference_number)}</code></td>"
            f"<td>{html.escape(', '.join(record.reason_flags))}</td>"
            f"<td>{html.escape(record.confidence)}</td>"
            f"<td>{html.escape('; '.join(record.parse_warnings))}</td>"
            "</tr>"
        )
    if not delta.records:
        parts.append("<tr><td></td><td></td><td>No matching file changes</td><td></td><td></td><td></td></tr>")
    parts.append("</table>")
    if delta.parse_warnings:
        parts.append(f"<p><strong>Collection warnings:</strong> {html.escape('; '.join(delta.parse_warnings))}</p>")
    parts.append(f"<p><strong>Limitations:</strong> {html.escape(USN_CHANGE_LIMITATION)}</p>")
    return "\n".join(parts)


def _html_download_origins(chains: list[DownloadOriginChain]) -> str:
    parts = [
        "<p>IronShield reads local Windows origin metadata and archive relationships only; recorded URLs are never contacted.</p>",
        "<table><tr><th>Risk</th><th>File / Archive member</th><th>Zone</th><th>Source host</th>"
        "<th>Referrer host</th><th>Storage context</th><th>Archive ancestry</th><th>Confidence</th><th>Warnings</th></tr>",
    ]
    for chain in _sorted_download_origins(chains):
        parts.append(
            "<tr>"
            f"<td class=\"{html.escape(chain.severity)}\">{html.escape(chain.severity)} ({chain.risk_score})</td>"
            f"<td><code>{html.escape(chain.subject_path)}</code></td>"
            f"<td>{html.escape(_zone_display(chain))}</td>"
            f"<td>{html.escape(chain.origin_host or '')}</td>"
            f"<td>{html.escape(chain.referrer_host or '')}</td>"
            f"<td>{html.escape(chain.path_context or '')}</td>"
            f"<td><code>{html.escape(' -> '.join(chain.archive_ancestors))}</code></td>"
            f"<td>{html.escape(chain.confidence)}</td>"
            f"<td>{html.escape('; '.join(chain.parse_warnings))}</td>"
            "</tr>"
        )
    if not chains:
        parts.append("<tr><td class=\"Clean\">Clean (0)</td><td>No readable download-origin metadata</td><td colspan=\"7\"></td></tr>")
    parts.append("</table>")
    parts.append(f"<p><strong>Limitations:</strong> {html.escape(DOWNLOAD_ORIGIN_LIMITATION)}</p>")
    return "\n".join(parts)


def _download_origin_chains(summary: ScanSummary | None) -> list[DownloadOriginChain]:
    if summary is None:
        return []
    return [
        finding.download_origin
        for finding in _flatten_findings(summary.findings)
        if finding.download_origin is not None
    ]


def _download_origin_payload(chains: list[DownloadOriginChain]) -> dict[str, object]:
    return {
        "chain_count": len(chains),
        "chains": [chain.to_dict() for chain in _sorted_download_origins(chains)],
        "limitations": DOWNLOAD_ORIGIN_LIMITATION,
    }


def _sorted_download_origins(chains: list[DownloadOriginChain]) -> list[DownloadOriginChain]:
    return sorted(chains, key=lambda item: (-item.risk_score, item.subject_path.casefold(), item.analyzed_at))


def _zone_display(chain: DownloadOriginChain) -> str:
    return f"{chain.zone_name} ({chain.zone_id})" if chain.zone_id is not None else chain.zone_name


def _protection_events(summary: BehaviorSummary | None) -> list[ProtectionControlEvent]:
    if summary is None:
        return []
    if summary.protection_events:
        return list(summary.protection_events)
    return protection_events_from_timeline(summary.timeline_events)


def _protection_events_payload(events: list[ProtectionControlEvent]) -> dict[str, object]:
    groups = [
        {"control": control, "severity": severity, "event_count": len(grouped_events)}
        for (control, severity), grouped_events in _group_protection_events(events)
    ]
    return {
        "event_count": len(events),
        "groups": groups,
        "control_explanations": dict(PROTECTION_CONTROL_EXPLANATIONS),
        "events": [event.to_dict() for event in _sorted_protection_events(events)],
        "limitations": PROTECTION_EVENT_LIMITATION,
    }


def _group_protection_events(
    events: list[ProtectionControlEvent],
) -> list[tuple[tuple[str, str], list[ProtectionControlEvent]]]:
    groups: dict[tuple[str, str], list[ProtectionControlEvent]] = {}
    for event in _sorted_protection_events(events):
        groups.setdefault((event.control, event.severity), []).append(event)
    return list(groups.items())


def _sorted_protection_events(events: list[ProtectionControlEvent]) -> list[ProtectionControlEvent]:
    control_order = {control: index for index, control in enumerate(PROTECTION_CONTROL_EXPLANATIONS)}
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Clean": 4}
    return sorted(
        events,
        key=lambda event: (
            control_order.get(event.control, len(control_order)),
            severity_order.get(event.severity, len(severity_order)),
            event.timestamp,
            event.event_id,
        ),
    )


def _control_label(control: str) -> str:
    return {
        "ASR": "Attack Surface Reduction (ASR)",
        "ControlledFolderAccess": "Controlled Folder Access",
        "NetworkProtection": "Network Protection",
        "DefenderConfig": "Defender Configuration",
    }.get(control, control)


def _sorted_usn_records(records: list[UsnChangeRecord]) -> list[UsnChangeRecord]:
    return sorted(records, key=lambda record: (record.timestamp, record.usn, record.file_name.casefold()))


def _md_cell(value: object) -> str:
    text = str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("\r\n", "\n").replace("\n", "<br>").replace("|", "\\|")


def _finding_adjustments_text(finding: ScanFinding) -> str:
    if not finding.score_adjustments:
        return ""
    return "; ".join(
        f"{adjustment.label} ({adjustment.delta:+d}): {adjustment.detail}"
        for adjustment in finding.score_adjustments
    )


def _finding_signature_text(finding: ScanFinding) -> str:
    parts = [part for part in (finding.signature_status, finding.signer) if part]
    return " / ".join(parts)
