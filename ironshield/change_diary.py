from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping

from .evidence import CollectionRun, EvidenceItem, normalize_subject, stable_id
from .health.models import HealthAssessment, HealthDeduction, HealthSignal
from .models import utc_now_iso
from .posture.models import ChangeDirection, PostureChange, PostureSeverity, SettingState


GUIDED_CHECK_SCHEMA = "ironshield.guided-check.v1"
CHANGE_DIARY_SCHEMA = "ironshield.change-diary.v1"


class ChangeCategory(str, Enum):
    EXPECTED = "Expected"
    WORTH_REVIEWING = "Worth Reviewing"
    NEEDS_ATTENTION = "Needs Attention"


@dataclass(frozen=True)
class ChangeDiaryItem:
    item_id: str
    category: ChangeCategory
    domain_id: str
    kind: str
    title: str
    summary: str
    why_this_matters: str
    observed_at: str
    evidence_source: str
    evidence_strength: str
    recommended_action: str
    action_boundary: str
    action_id: str = ""
    limitations: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    source_severity: str = "Informational"

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "category": self.category.value,
            "domain_id": self.domain_id,
            "kind": self.kind,
            "title": self.title,
            "summary": self.summary,
            "why_this_matters": self.why_this_matters,
            "observed_at": self.observed_at,
            "evidence_source": self.evidence_source,
            "evidence_strength": self.evidence_strength,
            "recommended_action": self.recommended_action,
            "action_boundary": self.action_boundary,
            "action_id": self.action_id,
            "limitations": list(self.limitations),
            "evidence_refs": list(self.evidence_refs),
            "source_severity": self.source_severity,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ChangeDiaryItem":
        raw_category = str(value.get("category", ChangeCategory.WORTH_REVIEWING.value))
        try:
            category = ChangeCategory(raw_category)
        except ValueError:
            category = ChangeCategory.WORTH_REVIEWING
        return cls(
            item_id=str(value.get("item_id", value.get("id", ""))),
            category=category,
            domain_id=str(value.get("domain_id", "")),
            kind=str(value.get("kind", "")),
            title=str(value.get("title", "Observed security change")),
            summary=str(value.get("summary", "")),
            why_this_matters=str(value.get("why_this_matters", "")),
            observed_at=str(value.get("observed_at", "")),
            evidence_source=str(value.get("evidence_source", "")),
            evidence_strength=str(value.get("evidence_strength", "Derived")),
            recommended_action=str(value.get("recommended_action", "")),
            action_boundary=str(value.get("action_boundary", "")),
            action_id=str(value.get("action_id", "")),
            limitations=tuple(str(item) for item in value.get("limitations", ()) if str(item)),
            evidence_refs=tuple(str(item) for item in value.get("evidence_refs", ()) if str(item)),
            source_severity=str(value.get("source_severity", "Informational")),
        )


@dataclass(frozen=True)
class ChangeDiary:
    diary_id: str
    current_session_id: str
    current_assessment_id: str
    current_observed_at: str
    baseline_session_id: str = ""
    baseline_assessment_id: str = ""
    baseline_observed_at: str = ""
    generated_at: str = field(default_factory=utc_now_iso)
    items: tuple[ChangeDiaryItem, ...] = ()
    comparison_limitations: tuple[str, ...] = ()
    schema: str = CHANGE_DIARY_SCHEMA

    @property
    def baseline_available(self) -> bool:
        return bool(self.baseline_session_id and self.baseline_assessment_id)

    @property
    def counts(self) -> dict[str, int]:
        values = {category.value: 0 for category in ChangeCategory}
        for item in self.items:
            values[item.category.value] += 1
        return values

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "diary_id": self.diary_id,
            "current_session_id": self.current_session_id,
            "current_assessment_id": self.current_assessment_id,
            "current_observed_at": self.current_observed_at,
            "baseline_session_id": self.baseline_session_id,
            "baseline_assessment_id": self.baseline_assessment_id,
            "baseline_observed_at": self.baseline_observed_at,
            "baseline_available": self.baseline_available,
            "generated_at": self.generated_at,
            "counts": self.counts,
            "comparison_limitations": list(self.comparison_limitations),
            "items": [item.to_dict() for item in self.items],
        }


def build_change_diary(
    *,
    current: HealthAssessment,
    current_session: CollectionRun,
    previous: HealthAssessment | None = None,
    previous_session: CollectionRun | None = None,
    posture_changes: Iterable[PostureChange] = (),
) -> ChangeDiary:
    """Build a local derived comparison without changing source scores or state."""

    current = HealthAssessment.from_dict(current.to_dict())
    if previous is not None:
        previous = HealthAssessment.from_dict(previous.to_dict())
    baseline_available = previous is not None and previous_session is not None
    baseline_session_id = previous_session.id if previous_session is not None else ""
    baseline_assessment_id = previous.assessment_id if previous is not None else ""
    baseline_observed_at = previous.observed_at if previous is not None else ""
    diary_id = stable_id(
        "run",
        "security-change-diary",
        current_session.id,
        current.assessment_id,
        baseline_session_id,
        baseline_assessment_id,
    )
    if not baseline_available:
        return ChangeDiary(
            diary_id=diary_id,
            current_session_id=current_session.id,
            current_assessment_id=current.assessment_id,
            current_observed_at=current.observed_at,
            comparison_limitations=(
                "No prior completed Guided Check has a validated health assessment, so IronShield cannot yet describe what changed.",
            ),
        )

    assert previous is not None
    assert previous_session is not None
    current_signals = {item.signal_id: item for item in current.signals}
    previous_signals = {item.signal_id: item for item in previous.signals}
    posture_values = tuple(posture_changes)
    posture_signal_ids = {item.setting_id for item in posture_values}
    items: list[ChangeDiaryItem] = []

    for change in posture_values:
        items.append(_posture_item(change, current, current_signals))

    items.extend(
        _coverage_transition_items(
            current,
            previous,
            current_signals,
            previous_signals,
            excluded_signal_ids=posture_signal_ids,
        )
    )
    items.extend(
        _deduction_transition_items(
            current,
            previous,
            current_signals,
            previous_signals,
            excluded_signal_ids=posture_signal_ids,
        )
    )
    items.extend(_session_coverage_items(current_session, previous_session, current.observed_at))
    items = _deduplicate_items(items)
    items.sort(key=_item_sort_key)
    limitations = _comparison_limitations(current_session)
    return ChangeDiary(
        diary_id=diary_id,
        current_session_id=current_session.id,
        current_assessment_id=current.assessment_id,
        current_observed_at=current.observed_at,
        baseline_session_id=previous_session.id,
        baseline_assessment_id=previous.assessment_id,
        baseline_observed_at=previous.observed_at,
        items=tuple(items),
        comparison_limitations=limitations,
    )


def project_change_diary(workspace: object, diary: ChangeDiary) -> CollectionRun:
    """Persist the derived diary through existing Workspace v2 run/evidence types."""

    status = "Completed" if diary.baseline_available else "No baseline"
    run = CollectionRun(
        id=diary.diary_id,
        kind="security_change_diary",
        status=status,
        started_at=diary.generated_at,
        finished_at=diary.generated_at,
        summary={
            "item_count": len(diary.items),
            "needs_attention": diary.counts[ChangeCategory.NEEDS_ATTENTION.value],
            "worth_reviewing": diary.counts[ChangeCategory.WORTH_REVIEWING.value],
            "expected": diary.counts[ChangeCategory.EXPECTED.value],
            "baseline_available": diary.baseline_available,
            "comparison_limitation_count": len(diary.comparison_limitations),
        },
        metadata={
            "schema": CHANGE_DIARY_SCHEMA,
            "current_session_id": diary.current_session_id,
            "current_assessment_id": diary.current_assessment_id,
            "current_observed_at": diary.current_observed_at,
            "baseline_session_id": diary.baseline_session_id,
            "baseline_assessment_id": diary.baseline_assessment_id,
            "baseline_observed_at": diary.baseline_observed_at,
            "comparison_limitations": list(diary.comparison_limitations),
            "derived": True,
        },
    )
    add_run = getattr(workspace, "add_run")
    add_evidence = getattr(workspace, "add_evidence")
    evidence_map = getattr(workspace, "evidence")
    add_run(run)
    for evidence_id, evidence in tuple(evidence_map.items()):
        if evidence.source_run_id == run.id and evidence.type == "SecurityChange":
            del evidence_map[evidence_id]
    for item in diary.items:
        add_evidence(_evidence_from_diary_item(item, run.id), save=False)
    getattr(workspace, "save")()
    return run


def latest_change_diary(workspace: object) -> ChangeDiary | None:
    runs = [
        run
        for run in getattr(workspace, "runs", {}).values()
        if run.kind == "security_change_diary"
        and isinstance(run.metadata, dict)
        and run.metadata.get("schema") == CHANGE_DIARY_SCHEMA
    ]
    if not runs:
        return None
    run = max(runs, key=lambda item: item.finished_at or item.started_at)
    items = [
        _diary_item_from_evidence(item)
        for item in getattr(workspace, "evidence", {}).values()
        if item.type == "SecurityChange" and item.source_run_id == run.id
    ]
    metadata = run.metadata
    return ChangeDiary(
        diary_id=run.id,
        current_session_id=str(metadata.get("current_session_id", "")),
        current_assessment_id=str(metadata.get("current_assessment_id", "")),
        current_observed_at=str(metadata.get("current_observed_at", run.finished_at)),
        baseline_session_id=str(metadata.get("baseline_session_id", "")),
        baseline_assessment_id=str(metadata.get("baseline_assessment_id", "")),
        baseline_observed_at=str(metadata.get("baseline_observed_at", "")),
        generated_at=run.finished_at or run.started_at,
        items=tuple(sorted(items, key=_item_sort_key)),
        comparison_limitations=tuple(
            str(item) for item in metadata.get("comparison_limitations", ()) if str(item)
        ),
    )


def change_diary_summary_text(diary: ChangeDiary | None) -> str:
    if diary is None:
        return "No completed comparison yet. Run Full Check twice to establish a trustworthy prior observation."
    if not diary.baseline_available:
        return "This completed check established a baseline. Run Full Check again to see what changed."
    counts = diary.counts
    comparison = f"Compared with {diary.baseline_observed_at or 'the prior completed check'}."
    limitation = (
        f" {len(diary.comparison_limitations)} comparison limitation(s) remain visible."
        if diary.comparison_limitations
        else ""
    )
    if not diary.items:
        return f"No notable comparable changes were observed. {comparison}{limitation}"
    return (
        f"{counts[ChangeCategory.NEEDS_ATTENTION.value]} Needs Attention, "
        f"{counts[ChangeCategory.WORTH_REVIEWING.value]} Worth Reviewing, and "
        f"{counts[ChangeCategory.EXPECTED.value]} Expected. {comparison}{limitation}"
    )


def _posture_item(
    change: PostureChange,
    current: HealthAssessment,
    signals: Mapping[str, HealthSignal],
) -> ChangeDiaryItem:
    coverage_states = {SettingState.UNKNOWN, SettingState.UNAVAILABLE, SettingState.NOT_APPLICABLE}
    restored = change.old_state in coverage_states and change.new_state not in coverage_states
    lost = change.new_state in coverage_states
    if restored:
        category = ChangeCategory.EXPECTED
    elif lost or change.direction is ChangeDirection.COVERAGE:
        category = ChangeCategory.WORTH_REVIEWING
    elif change.direction is ChangeDirection.DEGRADATION and change.severity in {
        PostureSeverity.HIGH,
        PostureSeverity.CRITICAL,
    }:
        category = ChangeCategory.NEEDS_ATTENTION
    elif change.direction is ChangeDirection.IMPROVEMENT:
        category = ChangeCategory.EXPECTED
    else:
        category = ChangeCategory.WORTH_REVIEWING
    signal = signals.get(change.setting_id)
    action_id = signal.action_id if signal is not None else ""
    why = (
        signal.why_this_matters
        if signal is not None and signal.why_this_matters
        else change.explanation
    )
    evidence_strength = "Coverage" if lost or restored or change.direction is ChangeDirection.COVERAGE else "Direct"
    limitations = [
        "The snapshots show observed Windows state; they do not identify who or what caused the change."
    ]
    if evidence_strength == "Coverage":
        limitations.append(
            "A coverage transition is not proof that a protection was enabled or disabled."
        )
    return ChangeDiaryItem(
        item_id=stable_id("security-change", current.assessment_id, "posture", change.change_id),
        category=category,
        domain_id=signal.domain_id if signal is not None else _domain_for_setting(change.setting_id),
        kind="Posture",
        title=change.name,
        summary=change.explanation,
        why_this_matters=why,
        observed_at=change.detected_at or current.observed_at,
        evidence_source=f"Windows posture snapshots {change.snapshot_before_id[:12]} -> {change.snapshot_after_id[:12]}",
        evidence_strength=evidence_strength,
        recommended_action=change.recommended_action,
        action_boundary=_action_boundary(action_id, "Protection > Change Detail"),
        action_id=action_id,
        limitations=tuple(limitations),
        evidence_refs=(change.change_id, change.snapshot_before_id, change.snapshot_after_id),
        source_severity=change.severity.value,
    )


def _coverage_transition_items(
    current: HealthAssessment,
    previous: HealthAssessment,
    current_signals: Mapping[str, HealthSignal],
    previous_signals: Mapping[str, HealthSignal],
    *,
    excluded_signal_ids: set[str],
) -> list[ChangeDiaryItem]:
    grouped: dict[tuple[str, str], list[tuple[HealthSignal | None, HealthSignal | None]]] = {}
    for signal_id in sorted(set(current_signals) | set(previous_signals)):
        if signal_id in excluded_signal_ids:
            continue
        old = previous_signals.get(signal_id)
        new = current_signals.get(signal_id)
        old_known = bool(old and old.applicable and old.known)
        new_known = bool(new and new.applicable and new.known)
        if old_known == new_known:
            continue
        domain = (new or old).domain_id if (new or old) is not None else "coverage"
        transition = "restored" if new_known else "lost"
        grouped.setdefault((domain, transition), []).append((old, new))

    items: list[ChangeDiaryItem] = []
    for (domain, transition), values in grouped.items():
        signals = [new or old for old, new in values if (new or old) is not None]
        names = [signal.name for signal in signals]
        sample = ", ".join(names[:3])
        if len(names) > 3:
            sample += f", plus {len(names) - 3} more"
        restored = transition == "restored"
        category = ChangeCategory.EXPECTED if restored else ChangeCategory.WORTH_REVIEWING
        title = f"{_domain_label(domain)} coverage {'was restored' if restored else 'became limited'}"
        summary = (
            f"Current evidence is available again for {sample}."
            if restored
            else f"Current evidence could not be verified for {sample}."
        )
        action_signal = next((signal for signal in signals if signal.action_id), signals[0])
        action = action_signal.recommended_action or "Run Full Check again and review provider availability."
        items.append(
            ChangeDiaryItem(
                item_id=stable_id(
                    "security-change",
                    current.assessment_id,
                    "coverage",
                    domain,
                    transition,
                    *(signal.signal_id for signal in signals),
                ),
                category=category,
                domain_id=domain,
                kind="Coverage",
                title=title,
                summary=summary,
                why_this_matters=(
                    "Restored coverage makes the current assessment more complete, but does not by itself prove a healthy state."
                    if restored
                    else "Missing, stale, or permission-limited evidence can hide a protection or maintenance change."
                ),
                observed_at=current.observed_at,
                evidence_source="Validated IronShield health assessments",
                evidence_strength="Coverage",
                recommended_action=action,
                action_boundary=_action_boundary(action_signal.action_id, "Guided Check"),
                action_id=action_signal.action_id,
                limitations=(
                    "Coverage status describes what IronShield could verify; it is not a security-state verdict.",
                ),
                evidence_refs=(previous.assessment_id, current.assessment_id, *(signal.signal_id for signal in signals)),
                source_severity="Informational",
            )
        )
    return items


def _deduction_transition_items(
    current: HealthAssessment,
    previous: HealthAssessment,
    current_signals: Mapping[str, HealthSignal],
    previous_signals: Mapping[str, HealthSignal],
    *,
    excluded_signal_ids: set[str],
) -> list[ChangeDiaryItem]:
    current_deductions = {item.deduction_id: item for item in current.deductions}
    previous_deductions = {item.deduction_id: item for item in previous.deductions}
    items: list[ChangeDiaryItem] = []
    for deduction_id in sorted(set(current_deductions) - set(previous_deductions)):
        deduction = current_deductions[deduction_id]
        if deduction.signal_id in excluded_signal_ids:
            continue
        signal = current_signals.get(deduction.signal_id)
        severity = deduction.severity.strip().casefold()
        known = bool(signal and signal.applicable and signal.known)
        category = (
            ChangeCategory.NEEDS_ATTENTION
            if known and severity in {"high", "critical"}
            else ChangeCategory.WORTH_REVIEWING
        )
        items.append(_deduction_item(current, deduction, signal, category, "appeared"))
    for deduction_id in sorted(set(previous_deductions) - set(current_deductions)):
        deduction = previous_deductions[deduction_id]
        if deduction.signal_id in excluded_signal_ids:
            continue
        signal = current_signals.get(deduction.signal_id) or previous_signals.get(deduction.signal_id)
        items.append(_deduction_item(current, deduction, signal, ChangeCategory.EXPECTED, "cleared"))
    return items


def _deduction_item(
    current: HealthAssessment,
    deduction: HealthDeduction,
    signal: HealthSignal | None,
    category: ChangeCategory,
    transition: str,
) -> ChangeDiaryItem:
    name = signal.name if signal is not None else deduction.signal_id
    cleared = transition == "cleared"
    summary = (
        f"The prior health deduction is no longer present: {deduction.explanation}"
        if cleared
        else deduction.explanation
    )
    action_id = signal.action_id if signal is not None else deduction.action_id
    return ChangeDiaryItem(
        item_id=stable_id(
            "security-change",
            current.assessment_id,
            "health-deduction",
            deduction.deduction_id,
            transition,
        ),
        category=category,
        domain_id=deduction.domain_id,
        kind="Health",
        title=f"{name}: {'prior issue cleared' if cleared else 'new attention item'}",
        summary=summary,
        why_this_matters=deduction.why_this_matters,
        observed_at=current.observed_at,
        evidence_source="Validated IronShield health assessments",
        evidence_strength="Derived",
        recommended_action=(
            "Confirm the improved observation remains stable in a later Full Check."
            if cleared
            else deduction.recommended_action
        ),
        action_boundary=_action_boundary(action_id, "Dashboard evidence"),
        action_id=action_id,
        limitations=(
            "This is a change in assessed evidence, not proof of cause or malicious activity.",
        ),
        evidence_refs=(deduction.deduction_id, deduction.signal_id, current.assessment_id),
        source_severity=deduction.severity,
    )


def _session_coverage_items(
    current_session: CollectionRun,
    previous_session: CollectionRun,
    observed_at: str,
) -> list[ChangeDiaryItem]:
    current_steps = _step_mapping(current_session)
    previous_steps = _step_mapping(previous_session)
    items: list[ChangeDiaryItem] = []
    for step in sorted(set(current_steps) | set(previous_steps)):
        current = current_steps.get(step, {})
        previous = previous_steps.get(step, {})
        current_comparable = bool(current.get("comparable", False))
        previous_comparable = bool(previous.get("comparable", False))
        if current_comparable == previous_comparable:
            continue
        restored = current_comparable
        limitations = tuple(str(item) for item in current.get("limitations", ()) if str(item))
        items.append(
            ChangeDiaryItem(
                item_id=stable_id(
                    "security-change",
                    current_session.id,
                    "session-coverage",
                    step,
                    "restored" if restored else "lost",
                ),
                category=ChangeCategory.EXPECTED if restored else ChangeCategory.WORTH_REVIEWING,
                domain_id=f"collector:{step}",
                kind="Coverage",
                title=f"{step.replace('_', ' ').title()} comparison {'was restored' if restored else 'became limited'}",
                summary=(
                    "The current completed check produced evidence that can be compared with a prior observation."
                    if restored
                    else str(current.get("detail", "The current completed check did not produce comparable evidence."))
                ),
                why_this_matters=(
                    "Comparable collection makes change detection more complete."
                    if restored
                    else "A collection gap can hide additions, removals, or configuration drift."
                ),
                observed_at=str(current.get("observed_at", observed_at)),
                evidence_source=f"Guided Check collector outcome: {step}",
                evidence_strength="Coverage",
                recommended_action="Run Full Check again and review the collector/provider status if the limitation persists.",
                action_boundary="Runs read-only collection and opens IronShield evidence only; no Windows setting is changed.",
                limitations=limitations or (
                    "Collector comparability describes evidence coverage, not device security state.",
                ),
                evidence_refs=(previous_session.id, current_session.id),
            )
        )
    return items


def _comparison_limitations(session: CollectionRun) -> tuple[str, ...]:
    limitations: list[str] = []
    for step, value in _step_mapping(session).items():
        if value.get("comparable", False):
            continue
        for limitation in value.get("limitations", ()):
            text = f"{step.replace('_', ' ').title()}: {limitation}"
            if text not in limitations:
                limitations.append(text)
    return tuple(limitations)


def _step_mapping(session: CollectionRun) -> dict[str, dict[str, Any]]:
    if not isinstance(session.metadata, dict):
        return {}
    raw = session.metadata.get("steps", {})
    if not isinstance(raw, dict):
        return {}
    return {str(key): dict(value) for key, value in raw.items() if isinstance(value, dict)}


def _evidence_from_diary_item(item: ChangeDiaryItem, source_run_id: str) -> EvidenceItem:
    payload = item.to_dict()
    metadata = {
        **payload,
        "schema": CHANGE_DIARY_SCHEMA,
        "derived": True,
        "timeline_hidden": True,
    }
    return EvidenceItem(
        id=item.item_id,
        type="SecurityChange",
        source_run_id=source_run_id,
        title=item.title,
        subject=item.summary,
        normalized_subject=normalize_subject(f"{item.category.value} {item.domain_id} {item.title}"),
        risk_score=0,
        risk_level="Informational",
        reason_summary=item.why_this_matters,
        observed_at=item.observed_at,
        metadata=metadata,
        detail=item.summary,
        raw_reference={
            "derived": True,
            "evidence_refs": list(item.evidence_refs),
        },
    )


def _diary_item_from_evidence(evidence: EvidenceItem) -> ChangeDiaryItem:
    value = dict(evidence.metadata)
    value.setdefault("item_id", evidence.id)
    value.setdefault("title", evidence.title)
    value.setdefault("summary", evidence.subject)
    value.setdefault("why_this_matters", evidence.reason_summary)
    value.setdefault("observed_at", evidence.observed_at)
    return ChangeDiaryItem.from_dict(value)


def _deduplicate_items(items: Iterable[ChangeDiaryItem]) -> list[ChangeDiaryItem]:
    values: dict[str, ChangeDiaryItem] = {}
    for item in items:
        values[item.item_id] = item
    return list(values.values())


def _item_sort_key(item: ChangeDiaryItem) -> tuple[int, str, str]:
    category_order = {
        ChangeCategory.NEEDS_ATTENTION: 0,
        ChangeCategory.WORTH_REVIEWING: 1,
        ChangeCategory.EXPECTED: 2,
    }
    return (category_order[item.category], item.observed_at, item.title.casefold())


def _action_boundary(action_id: str, fallback_view: str) -> str:
    if action_id:
        return "Opens an allowlisted Windows Security or Settings page only; IronShield will not change the setting."
    return f"Opens {fallback_view} for review only; IronShield will not change Windows settings or remediate automatically."


def _domain_for_setting(setting_id: str) -> str:
    key = setting_id.casefold()
    if key.startswith(("defender.", "firewall.", "system.smartscreen")):
        return "protection_configuration"
    if key.startswith("maintenance."):
        return "security_maintenance"
    if key.startswith("device.") or key == "system.uac":
        return "device_security"
    return "protection_configuration"


def _domain_label(domain_id: str) -> str:
    return {
        "protection_configuration": "Protection configuration",
        "device_security": "Device security",
        "security_maintenance": "Security maintenance",
        "threat_activity": "Threat activity",
    }.get(domain_id, domain_id.replace("_", " ").title())
