from __future__ import annotations

from collections import OrderedDict
from typing import Any

from .models import ScanSummary
from .policy import PilotPolicy


PRIMARY_GROUPS: "OrderedDict[str, tuple[str, tuple[tuple[str, str], ...]]]" = OrderedDict(
    (
        ("home", ("Dashboard", (("home", "Overview"), ("health_details", "All checks & evidence")))),
        (
            "scan",
            (
                "Scan",
                (
                    ("guide", "Guided Check"),
                    ("scan", "Files"),
                    ("watcher", "Folder Watcher"),
                    ("startup", "Startup"),
                    ("processes", "Processes"),
                    ("behavior", "Behavior / Network"),
                ),
            ),
        ),
        (
            "review",
            ("Review", (("triage", "Triage"), ("quarantine", "Quarantine"), ("allowlist", "Allowlist"))),
        ),
        (
            "posture",
            (
                "Protection",
                (
                    ("posture_dashboard", "Dashboard"),
                    ("posture_status", "Protection Status"),
                    ("posture_changes", "Recent Changes"),
                    ("posture_timeline", "Timeline"),
                    ("posture_snapshots", "Snapshots"),
                    ("posture_change", "Change Detail"),
                ),
            ),
        ),
        (
            "investigate",
            (
                "Investigate",
                (
                    ("investigations", "Timeline & Search"),
                    ("change_diary", "Change Diary"),
                    ("cases", "Cases"),
                    ("baselines", "Baselines"),
                ),
            ),
        ),
        ("reports", ("Reports", (("reports", "Reports"),))),
    )
)

VIEW_TITLES = {
    "home": ("Your security, at a glance", "Windows protection. Clearer answers."),
    "health_details": ("Checks & evidence", "Score contributors, coverage, recommendations, and saved history"),
    "guide": ("Guided Check", "Step-by-step local security workflow"),
    "scan": ("File Scanner", "Explainable static malware-risk scanning"),
    "watcher": ("Folder Watcher", "Live scan for changed files"),
    "startup": ("Startup Audit", "Read-only persistence review"),
    "processes": ("Processes", "Read-only running process snapshot"),
    "behavior": ("Behavior / Network", "Current process and outbound network context"),
    "investigations": ("Investigations", "Evidence timeline, search, and related context"),
    "change_diary": ("Security Change Diary", "Plain-language changes since the prior trustworthy Guided Check"),
    "cases": ("Cases", "Investigation workspace and evidence bundles"),
    "triage": ("Triage Queue", "Review evidence and record an outcome"),
    "posture_dashboard": ("Security Dashboard", "Current Windows protection posture, coverage, and drift"),
    "posture_status": ("Current Protection Status", "Read-only Windows security settings and collection coverage"),
    "posture_changes": ("Recent Security Changes", "Configuration drift, improvements, and coverage changes"),
    "posture_timeline": ("Security Timeline", "Append-only forensic history of observed posture changes"),
    "posture_snapshots": ("Snapshot History", "Immutable posture snapshots and point-in-time comparison"),
    "posture_change": ("Detailed Change View", "Old and new values, source, explanation, and recommended action"),
    "baselines": ("Baselines", "Saved snapshots and bounded NTFS file-change history"),
    "allowlist": ("Allowlist", "Auditable trust decisions"),
    "quarantine": ("Quarantine", "Reversible vault for suspicious files"),
    "reports": ("Reports", "Export HTML, Markdown, and JSON"),
}

VIEW_TO_GROUP = {
    view: group
    for group, (_label, views) in PRIMARY_GROUPS.items()
    for view, _view_label in views
}


def default_view_for_group(group: str) -> str:
    return PRIMARY_GROUPS[group][1][0][0]


def workplace_mode_text(policy: PilotPolicy) -> str:
    if policy.managed and policy.audit_only:
        return "WORKPLACE AUDIT MODE"
    if policy.managed:
        return f"MANAGED {policy.mode.upper()} MODE"
    return "LOCAL MODE"


def health_presentation(status: dict[str, Any] | None, policy: PilotPolicy) -> dict[str, str]:
    if status is None:
        return {
            "tone": "checking",
            "title": "Checking endpoint protection",
            "detail": "Verifying Defender, managed policy, and local storage.",
            "badges": f"Defender: Checking    Policy: {policy.policy_version}    Storage: Checking",
        }
    defender = status.get("defender", {})
    defender_on = (
        defender.get("status") == "collected"
        and defender.get("AntivirusEnabled") is True
        and defender.get("RealTimeProtectionEnabled") is True
        and str(defender.get("AMRunningMode", "")).casefold() in {"normal", "active"}
    )
    storage_ok = bool(status.get("storage", {}).get("workspace_valid", False))
    errors = tuple(str(error) for error in status.get("errors", ()))
    visible_errors = tuple(error for error in errors if not _package_signing_message(error))
    signature_only_failure = bool(errors) and not visible_errors and storage_ok
    healthy = bool(status.get("healthy")) or signature_only_failure
    generated_at = str(status.get("generated_at", "just now")).replace("T", " ").replace("+00:00", " UTC")
    if healthy:
        title = "Workplace protection is ready" if policy.managed else "IronShield is ready"
        detail = (
            f"Microsoft Defender remains active. IronShield is ready for local review. Last checked {generated_at}."
            if policy.managed
            else f"Local security checks are ready. Last checked {generated_at}."
        )
        tone = "healthy"
    else:
        title = "Protection check needs review"
        detail = (visible_errors[0] if visible_errors else "One or more endpoint health checks did not pass.") + f" Checked {generated_at}."
        tone = "attention"
    defender_text = "On" if defender_on else "Unverified"
    storage_text = "Ready" if storage_ok else "Problem"
    return {
        "tone": tone,
        "title": title,
        "detail": detail,
        "badges": (
            f"Defender: {defender_text}    Policy: {policy.policy_version} ({policy.mode})    "
            f"Storage: {storage_text}"
        ),
    }


def _package_signing_message(message: str) -> bool:
    normalized = message.strip().casefold()
    return "packaged ironshield executable" in normalized and any(
        marker in normalized
        for marker in ("authenticode", "signature", "unsigned", "not signed")
    )


def home_outcome(summary: ScanSummary | None, open_triage: int) -> tuple[str, str]:
    if summary is None:
        if open_triage:
            return f"{open_triage} item(s) still need review", "Open the Review workspace or run a fresh guided security check."
        return "Ready for your first security check", "Run the guided check to scan Downloads and collect local Windows context."
    if summary.cancelled:
        return "The last scan was cancelled", f"Review the {summary.suspicious_count} item(s) collected before cancellation, or run the check again."
    if summary.suspicious_count:
        return f"{summary.suspicious_count} item(s) need review", "A risk reason is not proof of malware. Review the evidence and record an outcome."
    if open_triage:
        return "No new file findings", f"The latest scan was clear, but {open_triage} earlier item(s) still need review."
    return "No urgent file findings", "The latest scan completed without items that require review."
