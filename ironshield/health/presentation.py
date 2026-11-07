from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .models import (
    HealthAssessment,
    HealthDeduction,
    HealthDomainResult,
    HealthSignal,
    HealthTrendPoint,
)


@dataclass(frozen=True)
class DomainCardState:
    domain_id: str
    title: str
    score_text: str
    coverage_text: str
    state: str
    strongest_deduction: str
    detail: str


@dataclass(frozen=True)
class AttentionItemState:
    deduction_id: str
    title: str
    priority: str
    severity: str
    observed_at: str
    points_text: str
    action_id: str
    detail: str
    why_this_matters: str
    recommended_action: str


@dataclass(frozen=True)
class DailyAnswerState:
    overall_text: str
    attention_text: str
    why_text: str
    next_step_text: str
    evidence_text: str


@dataclass(frozen=True)
class DefenseLayerState:
    layer_id: str
    title: str
    state: str
    detail: str


@dataclass(frozen=True)
class ActivityItemState:
    timestamp: str
    kind: str
    detail: str
    status: str


@dataclass(frozen=True)
class DashboardState:
    score_text: str
    confidence_text: str
    health_label: str
    trend_text: str
    last_refresh_text: str
    summary_text: str
    daily_answer: DailyAnswerState
    low_confidence: bool
    domain_cards: tuple[DomainCardState, ...]
    attention_items: tuple[AttentionItemState, ...]
    defense_layers: tuple[DefenseLayerState, ...]
    trend_points: tuple[HealthTrendPoint, ...]
    quick_actions: tuple[str, ...]
    keyboard_order: tuple[str, ...]


def dashboard_state(
    assessment: HealthAssessment | None,
    trend: Iterable[HealthTrendPoint] = (),
) -> DashboardState:
    points = tuple(trend)
    if assessment is None:
        return DashboardState(
            score_text="--",
            confidence_text="Not enough data",
            health_label="Collecting security evidence",
            trend_text="No prior assessment",
            last_refresh_text="Not refreshed yet",
            summary_text=(
                "IronShield is waiting for a read-only Windows protection "
                "snapshot. Missing data is not treated as healthy or disabled."
            ),
            daily_answer=_empty_daily_answer(),
            low_confidence=True,
            domain_cards=(),
            attention_items=(),
            defense_layers=_empty_defense_layers(),
            trend_points=points,
            quick_actions=_QUICK_ACTIONS,
            keyboard_order=_KEYBOARD_ORDER,
        )
    domains = tuple(_domain_card(item) for item in assessment.domains)
    attention_rows = [
        (attention_sort_key(item), _attention_item(item))
        for item in assessment.deductions
        if item.points > 0 or item.safety_cap is not None
    ]
    attention_rows.extend(
        (_coverage_gap_sort_key(item), _coverage_gap_attention_item(item))
        for item in assessment.signals
        if item.applicable and not item.known
    )
    attention = tuple(item for _key, item in sorted(attention_rows, key=lambda row: row[0]))
    confidence = (
        "Not enough data"
        if assessment.confidence_level == "Not enough data"
        else f"{assessment.confidence_level} confidence · {assessment.confidence_percent:.0f}% coverage"
    )
    return DashboardState(
        score_text=(
            "--"
            if assessment.overall_score is None
            else str(assessment.overall_score)
        ),
        confidence_text=confidence,
        health_label=assessment.health_label,
        trend_text=assessment.trend_direction,
        last_refresh_text=f"Last refresh {assessment.generated_at}",
        summary_text=assessment.explanation,
        daily_answer=_daily_answer(assessment, attention),
        low_confidence=assessment.confidence_level in {"Low", "Not enough data"},
        domain_cards=domains,
        attention_items=attention,
        defense_layers=_defense_layers(
            assessment.signals,
            assessment.confidence_percent,
            assessment.confidence_level,
        ),
        trend_points=points,
        quick_actions=_QUICK_ACTIONS,
        keyboard_order=_KEYBOARD_ORDER,
    )


def attention_sort_key(
    deduction: HealthDeduction,
) -> tuple[int, int, str, str]:
    severity_rank = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1,
        "Informational": 0,
    }.get(deduction.severity, 0)
    # Safety caps first, then higher severity, then older evidence so a
    # long-running unresolved item is not hidden by newer peers.
    return (
        0 if deduction.safety_cap is not None else 1,
        -severity_rank,
        deduction.observed_at,
        deduction.deduction_id,
    )


def attention_detail(deduction: HealthDeduction) -> str:
    opening = (
        "Opening the Windows page will only navigate to the relevant settings; "
        "IronShield will not change the setting."
        if deduction.action_id
        else "This recommendation keeps the decision in the existing IronShield review workflow."
    )
    return "\n".join(
        (
            f"Why this matters: {deduction.why_this_matters}",
            f"Current evidence: {deduction.evidence}",
            f"Last observation: {deduction.observed_at or 'Not available'}",
            f"Recommended action: {deduction.recommended_action}",
            f"What opening the Windows page will do: {opening}",
        )
    )


def coverage_gap_detail(signal: HealthSignal) -> str:
    opening = (
        "Opening the Windows page will only navigate to the relevant settings; "
        "IronShield will not change the setting."
        if signal.action_id
        else "This recommendation keeps the decision in the existing IronShield workflow."
    )
    return "\n".join(
        (
            f"Why this matters: {signal.why_this_matters}",
            f"Current evidence: {signal.evidence}",
            f"Last observation: {signal.observed_at or 'Not available'}",
            f"Recommended action: {signal.recommended_action}",
            f"What opening the Windows page will do: {opening}",
        )
    )


def _domain_card(domain: HealthDomainResult) -> DomainCardState:
    strongest = (
        sorted(domain.deductions, key=attention_sort_key)[0]
        if domain.deductions
        else None
    )
    return DomainCardState(
        domain_id=domain.domain_id,
        title=domain.name,
        score_text="--" if domain.score is None else str(domain.score),
        coverage_text=f"{domain.coverage_percent:.0f}% coverage",
        state=domain.state,
        strongest_deduction=(
            strongest.explanation
            if strongest is not None
            else "No known deduction in this domain."
        ),
        detail=domain.explanation,
    )


def _attention_item(deduction: HealthDeduction) -> AttentionItemState:
    priority = (
        f"Safety cap {deduction.safety_cap}"
        if deduction.safety_cap is not None
        else "Score deduction"
    )
    return AttentionItemState(
        deduction_id=deduction.deduction_id,
        title=deduction.explanation,
        priority=priority,
        severity=deduction.severity,
        observed_at=deduction.observed_at,
        points_text=(
            f"cap {deduction.safety_cap}"
            if deduction.safety_cap is not None
            else f"-{deduction.points:g}"
        ),
        action_id=deduction.action_id,
        detail=attention_detail(deduction),
        why_this_matters=deduction.why_this_matters,
        recommended_action=deduction.recommended_action,
    )


def _coverage_gap_sort_key(signal: HealthSignal) -> tuple[int, int, str, str]:
    return (2, 0, signal.observed_at, signal.signal_id)


def _coverage_gap_attention_item(signal: HealthSignal) -> AttentionItemState:
    return AttentionItemState(
        deduction_id=f"coverage:{signal.signal_id}",
        title=f"{signal.name}: {signal.state}",
        priority="Coverage gap",
        severity="Informational",
        observed_at=signal.observed_at,
        points_text="coverage",
        action_id=signal.action_id,
        detail=coverage_gap_detail(signal),
        why_this_matters=signal.why_this_matters,
        recommended_action=signal.recommended_action,
    )


def _empty_daily_answer() -> DailyAnswerState:
    return DailyAnswerState(
        overall_text="Not enough current evidence to say whether the device is broadly okay.",
        attention_text="No issue can be prioritized until a read-only snapshot is available.",
        why_text="Missing evidence can hide a protection or maintenance gap.",
        next_step_text=(
            "Refresh Dashboard or run Full Check. These collect evidence; "
            "IronShield will not change Windows settings."
        ),
        evidence_text="No assessment has been observed yet; missing data is not treated as healthy or disabled.",
    )


def _daily_answer(
    assessment: HealthAssessment,
    attention: tuple[AttentionItemState, ...],
) -> DailyAnswerState:
    score = assessment.overall_score
    coverage = assessment.confidence_percent
    if score is None or assessment.confidence_level in {"Low", "Not enough data"}:
        score_context = "no known score" if score is None else f"a known score of {score}/100"
        overall = (
            "Not enough current coverage to say broadly okay: "
            f"{score_context}, {coverage:.0f}% weighted coverage "
            f"({assessment.confidence_level.lower()} confidence)."
        )
    elif score >= 75:
        overall = (
            "Broadly okay based on current evidence: "
            f"{score}/100 ({assessment.health_label.lower()}) with "
            f"{assessment.confidence_level.lower()} confidence."
        )
    else:
        overall = (
            "Not broadly okay yet: "
            f"{score}/100 ({assessment.health_label.lower()}) with "
            f"{assessment.confidence_level.lower()} confidence."
        )

    if attention:
        top = attention[0]
        observed = top.observed_at or "not available"
        attention_text = (
            f"Top of {len(attention)} item(s): {top.title} "
            f"(observed {observed})."
        )
        why_text = top.why_this_matters or "Review the current evidence before deciding what to do."
        boundary = (
            "Opening the suggested Windows page only navigates; IronShield will not change the setting."
            if top.action_id
            else "This stays in IronShield's review workflow and does not change Windows settings."
        )
        next_step_text = f"{top.recommended_action} {boundary}".strip()
    else:
        attention_text = "No known deductions or signal-level coverage gaps currently need attention."
        why_text = "Continued monitoring helps catch changes without implying that IronShield replaces antivirus protection."
        next_step_text = "Keep monitoring and review new evidence as it appears; no Windows setting will be changed automatically."

    gaps = tuple(
        signal
        for signal in assessment.signals
        if signal.applicable and not signal.known
    )
    if gaps:
        counts: dict[str, int] = {}
        for signal in gaps:
            label = _gap_state_label(signal.state)
            counts[label] = counts.get(label, 0) + 1
        gap_summary = ", ".join(
            f"{count} {label}"
            for label, count in sorted(counts.items())
        )
        examples = ", ".join(signal.name for signal in gaps[:2])
        if len(gaps) > 2:
            examples += f", plus {len(gaps) - 2} more"
        evidence_text = (
            f"{coverage:.0f}% weighted coverage; evidence limits: {gap_summary}. "
            f"Examples: {examples}. Assessment observed {assessment.generated_at}."
        )
    elif coverage < 99.5:
        evidence_text = (
            f"{coverage:.0f}% weighted coverage; the assessment reports incomplete coverage, "
            "but no signal-level gap detail is available. "
            f"Assessment observed {assessment.generated_at}."
        )
    else:
        evidence_text = (
            "No current stale, missing, or permission-limited applicable signals. "
            f"Assessment observed {assessment.generated_at}."
        )
    return DailyAnswerState(
        overall_text=overall,
        attention_text=attention_text,
        why_text=why_text,
        next_step_text=next_step_text,
        evidence_text=evidence_text,
    )


def _gap_state_label(state: str) -> str:
    normalized = state.strip().casefold()
    return {
        "unknown": "missing or unknown",
        "permission limited": "permission-limited",
        "timed out": "timed-out",
        "not available": "unavailable",
    }.get(normalized, normalized or "unknown")


def _defense_layers(
    signals: tuple[HealthSignal, ...],
    confidence_percent: float,
    confidence_level: str,
) -> tuple[DefenseLayerState, ...]:
    by_id = {item.signal_id: item for item in signals}
    groups = (
        (
            "defender",
            "Defender",
            tuple(
                signal_id
                for signal_id in by_id
                if signal_id.startswith("defender.")
                and signal_id
                not in {
                    "defender.scan_history",
                    "defender.security_intelligence",
                }
            ),
        ),
        (
            "firewall_network",
            "Firewall and Network",
            ("firewall.domain", "firewall.private", "firewall.public"),
        ),
        (
            "device_security",
            "Device Security",
            tuple(
                signal_id
                for signal_id in by_id
                if signal_id.startswith("device.") or signal_id == "system.uac"
            ),
        ),
        (
            "updates_intelligence",
            "Updates and Intelligence",
            (
                "maintenance.windows_update",
                "maintenance.pending_restart",
                "defender.security_intelligence",
            ),
        ),
        (
            "scan_threat",
            "Scan and Threat Activity",
            (
                "maintenance.ironshield_broad_scan",
                "defender.scan_history",
                "threat.unresolved_evidence",
            ),
        ),
    )
    cards = [
        _layer_state(layer_id, title, [by_id[key] for key in ids if key in by_id])
        for layer_id, title, ids in groups
    ]
    known = sum(item.known for item in signals if item.applicable)
    applicable = sum(item.applicable for item in signals)
    gaps = [item for item in signals if item.applicable and not item.known]
    cards.append(
        DefenseLayerState(
            "monitoring_coverage",
            "Monitoring Coverage",
            "Healthy" if not gaps else "Coverage gap",
            (
                f"{confidence_percent:.0f}% weighted coverage ({confidence_level}); "
                f"{known}/{applicable} applicable health signals are currently known."
                + (
                    " Gaps: " + ", ".join(item.name for item in gaps[:3])
                    if gaps
                    else " No current coverage gaps."
                )
            ),
        )
    )
    return tuple(cards)


def recent_protection_activity(
    assessment: HealthAssessment | None,
    *,
    actions: Iterable[object] = (),
    evidence: Iterable[object] = (),
    runs: Iterable[object] = (),
    limit: int = 12,
) -> tuple[ActivityItemState, ...]:
    if limit <= 0:
        return ()
    rows: list[ActivityItemState] = []
    if assessment is not None:
        rows.append(
            ActivityItemState(
                assessment.generated_at,
                "Health score",
                assessment.explanation,
                assessment.health_label,
            )
        )
    for action in actions:
        action_type = _text(
            _field(action, "action_type", default="Recorded action")
        ) or "Recorded action"
        note = _text(_field(action, "note", default=""))
        old_value = _text(_field(action, "old_value", default=""))
        new_value = _text(_field(action, "new_value", default=""))
        detail = note or " -> ".join(
            item for item in (old_value, new_value) if item
        ) or "Recorded local action."
        rows.append(
            ActivityItemState(
                str(_field(action, "timestamp", default="")),
                action_type.replace("_", " ").title(),
                detail,
                new_value or "Recorded",
            )
        )
    for item in evidence:
        metadata = _mapping(_field(item, "metadata", default={}))
        evidence_type = str(_field(item, "type", default=""))
        is_defender_event = bool(metadata.get("protection_control_event")) or (
            evidence_type == "ProtectionControl"
        )
        if evidence_type != "PostureChange" and not is_defender_event:
            continue
        rows.append(
            ActivityItemState(
                str(_field(item, "observed_at", default="")),
                "Defender protection" if is_defender_event else "Posture change",
                str(
                    _field(item, "reason_summary", default="")
                    or _field(item, "title", default="Protection evidence")
                ),
                str(_field(item, "risk_level", default="Recorded")),
            )
        )
    broad_scan_scopes = {"guided_check", "downloads", "folder", "usb"}
    for run in runs:
        if str(_field(run, "kind", default="")).casefold() != "scan":
            continue
        metadata = _mapping(_field(run, "metadata", default={}))
        scope = str(metadata.get("scan_scope", "")).strip().casefold()
        status = str(_field(run, "status", default="Unknown"))
        eligible = bool(metadata.get("health_freshness_eligible")) or (
            status.casefold() == "completed" and scope in broad_scan_scopes
        )
        if not eligible:
            continue
        summary = _mapping(_field(run, "summary", default={}))
        scanned = summary.get("scanned_count")
        suspicious = summary.get("suspicious_count")
        details = [f"{scope.replace('_', ' ').title()} scan {status.casefold()}"]
        if scanned is not None:
            details.append(f"{scanned} file(s) scanned")
        if suspicious is not None:
            details.append(f"{suspicious} item(s) with risk reasons")
        rows.append(
            ActivityItemState(
                str(
                    _field(run, "finished_at", default="")
                    or _field(run, "started_at", default="")
                ),
                "Broad scan",
                "; ".join(details) + ".",
                status,
            )
        )
    unique: dict[tuple[str, str, str, str], ActivityItemState] = {}
    for item in rows:
        unique[(item.timestamp, item.kind, item.detail, item.status)] = item
    ordered = sorted(
        unique.values(),
        key=lambda item: (item.timestamp, item.kind, item.detail),
        reverse=True,
    )
    return tuple(ordered[:limit])


def trend_chart_series(
    points: Iterable[HealthTrendPoint],
) -> tuple[tuple[int | None, ...], tuple[float, ...]]:
    ordered = tuple(points)
    return (
        tuple(item.score for item in ordered),
        tuple(item.confidence_percent for item in ordered),
    )


def _layer_state(
    layer_id: str,
    title: str,
    signals: list[HealthSignal],
) -> DefenseLayerState:
    if not signals:
        return DefenseLayerState(
            layer_id,
            title,
            "Unknown",
            "No current signals are available for this layer.",
        )
    gaps = [item for item in signals if not item.known and item.applicable]
    attention = [
        item
        for item in signals
        if item.known and item.state not in {"Healthy"}
    ]
    if attention:
        state = "Needs attention"
        detail = attention[0].explanation
    elif gaps:
        state = "Coverage gap"
        detail = f"{len(gaps)} signal(s) are unknown or inaccessible."
    else:
        state = "Healthy"
        detail = f"{len(signals)} observed signal(s) are in the expected state."
    return DefenseLayerState(layer_id, title, state, detail)


def _empty_defense_layers() -> tuple[DefenseLayerState, ...]:
    return tuple(
        DefenseLayerState(layer_id, title, "Unknown", "Waiting for current evidence.")
        for layer_id, title in (
            ("defender", "Defender"),
            ("firewall_network", "Firewall and Network"),
            ("device_security", "Device Security"),
            ("updates_intelligence", "Updates and Intelligence"),
            ("scan_threat", "Scan and Threat Activity"),
            ("monitoring_coverage", "Monitoring Coverage"),
        )
    )


def _field(value: object, name: str, *, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _mapping(value: object) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _text(value: object) -> str:
    return "" if value is None else str(value).strip()


_QUICK_ACTIONS = (
    "Run Full Check",
    "Scan Downloads",
    "Review Findings",
    "Collect Posture",
    "Open Windows Security",
)

_KEYBOARD_ORDER = (
    "health_run_full_check",
    "health_scan_downloads",
    "health_review_findings",
    "health_collect_posture",
    "health_open_windows_security",
    "health_attention_tree",
    "health_attention_open",
)
