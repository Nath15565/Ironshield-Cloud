from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from ..posture.canonical import canonical_hash
from ..posture.models import PostureSetting, PostureSnapshot, SettingState
from .models import (
    HealthAssessment,
    HealthDeduction,
    HealthDomainResult,
    HealthSignal,
)


DOMAIN_WEIGHTS: dict[str, float] = {
    "protection_configuration": 40.0,
    "device_security": 20.0,
    "security_maintenance": 15.0,
    "threat_activity": 25.0,
}

DOMAIN_NAMES = {
    "protection_configuration": "Protection configuration",
    "device_security": "Device security",
    "security_maintenance": "Security maintenance",
    "threat_activity": "Threat activity",
}

# Signal weights are percentages within each independently visible domain.
SIGNAL_WEIGHTS: dict[str, dict[str, float]] = {
    "protection_configuration": {
        "defender.antivirus_enabled": 14.0,
        "defender.real_time_protection": 14.0,
        "defender.cloud_protection": 10.0,
        "defender.behavior_monitoring": 10.0,
        "defender.tamper_protection": 10.0,
        "defender.controlled_folder_access": 10.0,
        "firewall.domain": 7.0,
        "firewall.private": 7.0,
        "firewall.public": 8.0,
        "system.smartscreen": 10.0,
    },
    "device_security": {
        "device.memory_integrity": 15.0,
        "device.lsa_protection": 15.0,
        "device.virtualization_based_security": 10.0,
        "device.secure_boot": 15.0,
        "device.vulnerable_driver_blocklist": 10.0,
        "device.os_volume_encryption": 20.0,
        "system.uac": 15.0,
    },
    "security_maintenance": {
        "maintenance.windows_update": 25.0,
        "maintenance.pending_restart": 10.0,
        "defender.security_intelligence": 25.0,
        "defender.scan_history": 15.0,
        "maintenance.ironshield_broad_scan": 25.0,
    },
    "threat_activity": {
        "threat.unresolved_evidence": 100.0,
    },
}

ELIGIBLE_SCAN_SCOPES = frozenset({"guided_check", "downloads", "folder", "usb"})
UNRESOLVED_STATUSES = frozenset(
    {"New", "Reviewing", "Suspicious", "Needs Expert Review", "Needs Follow-up"}
)
THREAT_POINTS = {"Critical": 40, "High": 20, "Medium": 8, "Low": 2}
POSTURE_STALE_AFTER = timedelta(minutes=30)
THREAT_WINDOW = timedelta(days=30)


@dataclass(frozen=True)
class _SignalDefinition:
    signal_id: str
    domain_id: str
    name: str
    why: str
    recommendation: str
    action_id: str

    @property
    def weight(self) -> float:
        return SIGNAL_WEIGHTS[self.domain_id][self.signal_id]


@dataclass(frozen=True)
class _ThreatItem:
    key: str
    record_id: str
    title: str
    severity: str
    points: int
    observed_at: str
    status: str
    source: str
    evidence: str


_DEFINITIONS: tuple[_SignalDefinition, ...] = (
    _SignalDefinition(
        "defender.antivirus_enabled",
        "protection_configuration",
        "Microsoft Defender Antivirus",
        "An active antivirus engine is the primary layer that inspects files and processes for known and emerging threats.",
        "Review Virus & threat protection and confirm that an active antivirus provider is available.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.real_time_protection",
        "protection_configuration",
        "Real-time protection",
        "Real-time inspection can stop malicious content before it runs or persists.",
        "Review Virus & threat protection settings and turn on real-time protection if it is appropriate for this device.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.cloud_protection",
        "protection_configuration",
        "Cloud-delivered protection",
        "Cloud protection helps Defender respond quickly to newly observed threats.",
        "Review Defender cloud-delivered protection in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.behavior_monitoring",
        "protection_configuration",
        "Behavior monitoring",
        "Behavior monitoring can recognize suspicious activity that a static file signature may miss.",
        "Review Defender behavior protection in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.tamper_protection",
        "protection_configuration",
        "Tamper Protection",
        "Tamper Protection makes it harder for unwanted software to disable Defender safeguards.",
        "Review Tamper Protection in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.controlled_folder_access",
        "protection_configuration",
        "Controlled Folder Access",
        "Controlled Folder Access can reduce unauthorized changes to protected personal files.",
        "Review ransomware protection and Controlled Folder Access in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "firewall.domain",
        "protection_configuration",
        "Domain firewall",
        "The firewall limits unsolicited network access when Windows identifies a domain network.",
        "Review Firewall & network protection in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "firewall.private",
        "protection_configuration",
        "Private firewall",
        "The private firewall profile limits unsolicited access on trusted home or private networks.",
        "Review Firewall & network protection in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "firewall.public",
        "protection_configuration",
        "Public firewall",
        "Public networks are untrusted, so the public firewall profile is a critical exposure boundary.",
        "Review the Public network firewall profile in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "system.smartscreen",
        "protection_configuration",
        "Microsoft Defender SmartScreen",
        "SmartScreen warns about known malicious or low-reputation apps, sites, and downloads.",
        "Review App & browser control in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.memory_integrity",
        "device_security",
        "Memory Integrity",
        "Memory Integrity uses virtualization-backed isolation to make kernel-level code tampering harder.",
        "Review Core isolation details in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.lsa_protection",
        "device_security",
        "LSA protection",
        "LSA protection helps defend credentials handled by the Local Security Authority process.",
        "Review device security guidance; a restart or Windows policy may be required.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.virtualization_based_security",
        "device_security",
        "Virtualization-based security",
        "VBS isolates sensitive security operations from the normal Windows kernel.",
        "Review Device security in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.secure_boot",
        "device_security",
        "Secure Boot",
        "Secure Boot helps prevent untrusted boot software from loading before Windows.",
        "Review Device security and firmware guidance before changing Secure Boot.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.vulnerable_driver_blocklist",
        "device_security",
        "Vulnerable-driver blocklist",
        "The Microsoft vulnerable-driver blocklist helps stop known risky kernel drivers.",
        "Review Core isolation and the Microsoft vulnerable-driver blocklist.",
        "windows_security",
    ),
    _SignalDefinition(
        "device.os_volume_encryption",
        "device_security",
        "OS-volume encryption",
        "Device encryption or BitLocker reduces data exposure if the device or storage is lost.",
        "Review Device encryption. Opening the page does not enable encryption automatically.",
        "device_encryption",
    ),
    _SignalDefinition(
        "system.uac",
        "device_security",
        "User Account Control",
        "UAC separates routine work from administrative approval and helps limit silent elevation.",
        "Review User Account Control settings before making any change.",
        "windows_security",
    ),
    _SignalDefinition(
        "maintenance.windows_update",
        "security_maintenance",
        "Windows Update",
        "Security updates repair known weaknesses in Windows and supported components.",
        "Review available Windows updates. Opening Settings does not install an update.",
        "windows_update",
    ),
    _SignalDefinition(
        "maintenance.pending_restart",
        "security_maintenance",
        "Pending restart",
        "Some protection and update changes do not take effect until Windows restarts.",
        "Review Windows Update restart options and restart when it is safe to do so.",
        "windows_update_restart",
    ),
    _SignalDefinition(
        "defender.security_intelligence",
        "security_maintenance",
        "Defender security intelligence",
        "Current security intelligence improves Defender recognition of recently identified threats.",
        "Review protection updates in Windows Security.",
        "windows_security",
    ),
    _SignalDefinition(
        "defender.scan_history",
        "security_maintenance",
        "Defender scan recency",
        "A recent Defender scan adds an independent check of files and common persistence locations.",
        "Review scan options in Windows Security and run an appropriate scan.",
        "windows_security",
    ),
    _SignalDefinition(
        "maintenance.ironshield_broad_scan",
        "security_maintenance",
        "IronShield broad-scan freshness",
        "A completed broad IronShield scan provides current local evidence without treating a single file as device coverage.",
        "Run Full Check, Scan Downloads, scan a folder, or scan a USB drive.",
        "",
    ),
    _SignalDefinition(
        "threat.unresolved_evidence",
        "threat_activity",
        "Unresolved threat evidence",
        "Unresolved evidence deserves review even when protection settings look strong.",
        "Review each unresolved item and record an evidence-based outcome.",
        "",
    ),
)

_DEFINITION_BY_ID = {item.signal_id: item for item in _DEFINITIONS}


class HealthEngine:
    """Calculate an additive health orchestration score without changing posture."""

    def __init__(self, *, stale_after: timedelta = POSTURE_STALE_AFTER) -> None:
        self.stale_after = stale_after
        for domain_id, weights in SIGNAL_WEIGHTS.items():
            if round(sum(weights.values()), 6) != 100.0:
                raise ValueError(f"Health signal weights for {domain_id} must sum to 100.")
        if round(sum(DOMAIN_WEIGHTS.values()), 6) != 100.0:
            raise ValueError("Health domain weights must sum to 100.")

    def assess(
        self,
        *,
        posture_snapshot: PostureSnapshot | None,
        endpoint_readiness: Mapping[str, Any] | None,
        workspace: object | None,
        source: str = "reconciliation",
        now: datetime | None = None,
        previous: HealthAssessment | None = None,
        defender_events: Iterable[object] = (),
    ) -> HealthAssessment:
        observed_now = _utc_datetime(now or datetime.now(timezone.utc))
        generated_at = _iso(observed_now)
        settings = posture_snapshot.setting_map if posture_snapshot is not None else {}
        posture_stale = _snapshot_is_stale(posture_snapshot, observed_now, self.stale_after)

        signals: list[HealthSignal] = []
        fractions: dict[str, float] = {}
        for definition in _DEFINITIONS:
            if definition.signal_id in {
                "maintenance.ironshield_broad_scan",
                "threat.unresolved_evidence",
            }:
                continue
            signal, fraction = self._posture_signal(
                definition,
                settings.get(definition.signal_id),
                posture_snapshot,
                posture_stale,
                endpoint_readiness,
                observed_now,
            )
            signals.append(signal)
            if fraction is not None:
                fractions[signal.signal_id] = fraction

        scan_signal, scan_fraction = _broad_scan_signal(workspace, observed_now)
        signals.append(scan_signal)
        if scan_fraction is not None:
            fractions[scan_signal.signal_id] = scan_fraction

        threat_items = _unresolved_threat_items(workspace, observed_now)
        threat_signal, threat_fraction, threat_deductions = _threat_signal(
            workspace,
            threat_items,
            observed_now,
        )
        signals.append(threat_signal)
        if threat_fraction is not None:
            fractions[threat_signal.signal_id] = threat_fraction

        domain_results: list[HealthDomainResult] = []
        all_deductions: list[HealthDeduction] = []
        for domain_id in DOMAIN_WEIGHTS:
            domain_signals = tuple(item for item in signals if item.domain_id == domain_id)
            extras = threat_deductions if domain_id == "threat_activity" else ()
            domain = _domain_result(domain_id, domain_signals, fractions, extras, generated_at)
            domain_results.append(domain)
            all_deductions.extend(domain.deductions)

        applicable_weight = 0.0
        known_weight = 0.0
        earned_weight = 0.0
        for domain in domain_results:
            factor = domain.weight_percent / 100.0
            applicable_weight += domain.applicable_weight * factor
            known_weight += domain.known_weight * factor
            for signal in domain.signals:
                if signal.known and signal.applicable:
                    earned_weight += signal.score_contribution * factor

        if known_weight:
            uncapped_score: int | None = max(
                0, min(100, round((earned_weight / known_weight) * 100))
            )
        else:
            uncapped_score = None
        confidence_percent = (
            round((known_weight / applicable_weight) * 100, 2)
            if applicable_weight
            else 0.0
        )
        confidence_level = _confidence_level(confidence_percent, known_weight)

        active_provider = _active_antivirus_provider(
            settings.get("security_center.antivirus_providers"),
            signals,
            posture_stale,
            endpoint_readiness,
            observed_now,
            self.stale_after,
        )
        safety_deductions = _safety_cap_deductions(
            signals,
            threat_items,
            active_provider,
            uncapped_score,
            generated_at,
        )
        caps = tuple(
            item.safety_cap
            for item in safety_deductions
            if item.safety_cap is not None
        )
        overall_score = (
            min((uncapped_score, *caps))
            if uncapped_score is not None and caps
            else uncapped_score
        )
        all_deductions.extend(safety_deductions)
        all_deductions.sort(key=_deduction_sort_key)

        state = "Not enough data" if overall_score is None else _score_state(overall_score)
        health_label = state
        trend_direction = _trend_direction(previous, overall_score)
        strongest = all_deductions[0] if all_deductions else None
        if overall_score is None:
            explanation = (
                "No health signals are currently known. Unknown, unsupported, "
                "permission-limited, and stale observations are not scored as healthy or disabled."
            )
            recommendation = "Collect a fresh read-only protection snapshot."
        else:
            explanation = (
                f"Score {overall_score}/100 from {confidence_percent:.0f}% observable weighted coverage. "
                "Health and confidence are calculated separately."
            )
            recommendation = (
                strongest.recommended_action
                if strongest is not None
                else "Keep monitoring and review new evidence as it appears."
            )

        source_state_hash = _source_state_hash(
            signals,
            threat_deductions,
            safety_deductions,
            active_provider,
            defender_events,
        )
        return HealthAssessment.create(
            source_state_hash=source_state_hash,
            source=source,
            state=state,
            overall_score=overall_score,
            uncapped_score=uncapped_score,
            confidence_percent=confidence_percent,
            confidence_level=confidence_level,
            health_label=health_label,
            trend_direction=trend_direction,
            known_weight=known_weight,
            applicable_weight=applicable_weight,
            explanation=explanation,
            recommended_action=recommendation,
            domains=domain_results,
            deductions=all_deductions,
            applied_safety_caps=caps,
            generated_at=generated_at,
            observed_at=generated_at,
        )

    def _posture_signal(
        self,
        definition: _SignalDefinition,
        setting: PostureSetting | None,
        snapshot: PostureSnapshot | None,
        posture_stale: bool,
        endpoint: Mapping[str, Any] | None,
        now: datetime,
    ) -> tuple[HealthSignal, float | None]:
        endpoint_fallback = (
            _endpoint_signal_value(definition.signal_id, endpoint, now, self.stale_after)
            if setting is None or not _setting_is_known(setting) or posture_stale
            else None
        )
        if endpoint_fallback is not None:
            value, source, observed_at = endpoint_fallback
            fraction = 1.0 if value else 0.0
            return _known_signal(
                definition,
                fraction,
                source,
                observed_at,
                evidence=f"Endpoint readiness reported {definition.name}: {'enabled' if value else 'disabled'}.",
            )

        observed_at = snapshot.collected_at if snapshot is not None else ""
        if setting is None:
            return _gap_signal(
                definition,
                "Unknown",
                "posture",
                observed_at,
                "No current posture observation was available for this control.",
            )
        source_status = str(setting.metadata.get("source_status", "")).strip()
        if posture_stale:
            return _gap_signal(
                definition,
                "Stale",
                setting.source,
                observed_at,
                "The latest posture observation is older than two monitoring intervals.",
                evidence=_setting_evidence(setting),
            )
        if source_status.casefold() == "unsupported":
            return _gap_signal(
                definition,
                "Unsupported",
                setting.source,
                observed_at,
                setting.explanation or "This Windows provider is unsupported.",
                evidence=_setting_evidence(setting),
            )
        if source_status.casefold() == "permission limited":
            return _gap_signal(
                definition,
                "Permission limited",
                setting.source,
                observed_at,
                setting.explanation or "Windows did not expose this value with current permissions.",
                evidence=_setting_evidence(setting),
            )
        source_gap_state = {
            "timeout": "Timed out",
            "malformed": "Malformed",
            "unavailable": "Unavailable",
            "cancelled": "Cancelled",
        }.get(source_status.casefold())
        if source_gap_state is not None:
            return _gap_signal(
                definition,
                source_gap_state,
                setting.source,
                observed_at,
                setting.explanation
                or f"The {definition.name} provider reported {source_gap_state.casefold()} data.",
                evidence=_setting_evidence(setting),
            )
        if setting.state is SettingState.NOT_APPLICABLE and source_status.casefold() != "unsupported":
            return _gap_signal(
                definition,
                "Not applicable",
                setting.source,
                observed_at,
                setting.explanation or "This control does not apply to the current device.",
                applicable=False,
                evidence=_setting_evidence(setting),
            )
        if not _setting_is_known(setting):
            state = (
                "Unavailable"
                if setting.state is SettingState.UNAVAILABLE
                else "Unknown"
            )
            return _gap_signal(
                definition,
                state,
                setting.source,
                observed_at,
                setting.explanation or "Windows did not provide a usable value.",
                evidence=_setting_evidence(setting),
            )
        fraction = _setting_health_fraction(definition.signal_id, setting, now)
        if fraction is None:
            return _gap_signal(
                definition,
                "Unknown",
                setting.source,
                observed_at,
                "The observed value does not prove the current protected runtime state.",
                evidence=_setting_evidence(setting),
            )
        return _known_signal(
            definition,
            fraction,
            setting.source,
            observed_at,
            evidence=_setting_evidence(setting),
        )


def calculate_broad_scan_freshness(
    runs: Iterable[object],
    *,
    now: datetime | None = None,
) -> tuple[int, str | None, str | None]:
    observed_now = _utc_datetime(now or datetime.now(timezone.utc))
    eligible: list[tuple[datetime, str]] = []
    for run in runs:
        status = str(_field(run, "status", default="")).strip().casefold()
        if status != "completed":
            continue
        metadata = _mapping(_field(run, "metadata", default={}))
        scope = str(metadata.get("scan_scope", "")).strip().casefold()
        if scope not in ELIGIBLE_SCAN_SCOPES:
            continue
        finished_text = str(_field(run, "finished_at", default=""))
        finished = _parse_datetime(finished_text)
        if finished is None:
            continue
        eligible.append((finished, scope))
    if not eligible:
        return 0, None, None
    finished, scope = max(eligible, key=lambda item: item[0])
    age_days = max(0, int((observed_now - finished).total_seconds() // 86400))
    if age_days <= 7:
        score = 100
    elif age_days <= 14:
        score = 75
    elif age_days <= 30:
        score = 40
    else:
        score = 0
    return score, _iso(finished), scope


def _broad_scan_signal(
    workspace: object | None,
    now: datetime,
) -> tuple[HealthSignal, float | None]:
    definition = _DEFINITION_BY_ID["maintenance.ironshield_broad_scan"]
    if workspace is None:
        return (
            _gap_signal(
                definition,
                "Unavailable",
                "workspace:runs",
                "",
                "The workspace scan history could not be loaded.",
            )[0],
            None,
        )
    runs_value = _field(workspace, "runs", default={})
    runs = runs_value.values() if isinstance(runs_value, Mapping) else runs_value or ()
    score, finished_at, scope = calculate_broad_scan_freshness(runs, now=now)
    if finished_at is None:
        evidence = (
            "No completed Guided Check, Downloads, folder, or USB scan is recorded. "
            "Single-file and watcher scans do not reset this clock."
        )
        observed_at = _iso(now)
    else:
        evidence = f"Latest eligible {scope.replace('_', ' ')} scan completed {finished_at}."
        observed_at = finished_at
    signal, fraction = _known_signal(
        definition,
        score / 100.0,
        "workspace:runs",
        observed_at,
        evidence=evidence,
    )
    return signal, fraction


def _threat_signal(
    workspace: object | None,
    items: Sequence[_ThreatItem],
    now: datetime,
) -> tuple[HealthSignal, float | None, tuple[HealthDeduction, ...]]:
    definition = _DEFINITION_BY_ID["threat.unresolved_evidence"]
    if workspace is None:
        signal, _ = _gap_signal(
            definition,
            "Unavailable",
            "workspace:triage",
            "",
            "The local triage state could not be loaded.",
        )
        return signal, None, ()
    total = min(100, sum(item.points for item in items))
    score = 100 - total
    evidence = (
        f"{len(items)} unique unresolved item(s) observed in the last 30 days; "
        f"threat-activity deduction {total}/100."
        if items
        else "No unresolved triage evidence observed within the last 30 days."
    )
    signal, fraction = _known_signal(
        definition,
        score / 100.0,
        "workspace:triage",
        _iso(now),
        evidence=evidence,
    )
    deductions = tuple(
        HealthDeduction(
            deduction_id=_stable_id("threat", item.key, item.status, item.severity),
            domain_id="threat_activity",
            signal_id=definition.signal_id,
            source=item.source or "workspace:triage",
            observed_at=item.observed_at,
            state=item.status,
            points=float(item.points),
            score_contribution=-float(item.points),
            severity=item.severity,
            explanation=f"{item.severity} unresolved evidence: {item.title}",
            recommended_action=definition.recommendation,
            why_this_matters=definition.why,
            evidence=item.evidence,
        )
        for item in items
    )
    return signal, fraction, deductions


def _domain_result(
    domain_id: str,
    signals: tuple[HealthSignal, ...],
    fractions: Mapping[str, float],
    extra_deductions: Sequence[HealthDeduction],
    observed_at: str,
) -> HealthDomainResult:
    applicable_weight = sum(item.weight for item in signals if item.applicable)
    known_weight = sum(
        item.weight for item in signals if item.applicable and item.known
    )
    earned = sum(
        item.score_contribution
        for item in signals
        if item.applicable and item.known
    )
    score = round((earned / known_weight) * 100) if known_weight else None
    coverage = (
        round((known_weight / applicable_weight) * 100, 2)
        if applicable_weight
        else 0.0
    )
    deductions: list[HealthDeduction] = list(extra_deductions)
    extra_signal_ids = {item.signal_id for item in extra_deductions}
    for signal in signals:
        if (
            not signal.known
            or not signal.applicable
            or signal.signal_id in extra_signal_ids
        ):
            continue
        fraction = fractions.get(signal.signal_id, 0.0)
        points = signal.weight * (1.0 - fraction)
        if points <= 0:
            continue
        deductions.append(
            HealthDeduction(
                deduction_id=_stable_id(
                    "health", domain_id, signal.signal_id, signal.state, signal.evidence
                ),
                domain_id=domain_id,
                signal_id=signal.signal_id,
                source=signal.source,
                observed_at=signal.observed_at,
                state=signal.state,
                points=round(points, 2),
                score_contribution=round(
                    -(DOMAIN_WEIGHTS[domain_id] * points / 100.0), 2
                ),
                severity=signal.severity,
                explanation=signal.explanation,
                recommended_action=signal.recommended_action,
                why_this_matters=signal.why_this_matters,
                evidence=signal.evidence,
                action_id=signal.action_id,
            )
        )
    deductions.sort(key=_deduction_sort_key)
    strongest = deductions[0] if deductions else None
    if score is None:
        state = "Unknown"
        explanation = (
            f"{DOMAIN_NAMES[domain_id]} has no currently known signals; "
            f"coverage is {coverage:.0f}%."
        )
    else:
        state = _score_state(score)
        explanation = (
            f"{DOMAIN_NAMES[domain_id]} score {score}/100 with {coverage:.0f}% "
            "of applicable signal weight observed."
        )
    recommendation = (
        strongest.recommended_action
        if strongest is not None
        else "Continue monitoring this defense layer."
    )
    return HealthDomainResult(
        domain_id=domain_id,
        name=DOMAIN_NAMES[domain_id],
        weight_percent=DOMAIN_WEIGHTS[domain_id],
        source="health-engine",
        observed_at=observed_at,
        state=state,
        score=score,
        score_contribution=round(
            DOMAIN_WEIGHTS[domain_id] * (score or 0) / 100.0, 2
        ),
        coverage_percent=coverage,
        known_weight=round(known_weight, 2),
        applicable_weight=round(applicable_weight, 2),
        explanation=explanation,
        recommended_action=recommendation,
        signals=signals,
        deductions=tuple(deductions),
    )


def _known_signal(
    definition: _SignalDefinition,
    fraction: float,
    source: str,
    observed_at: str,
    *,
    evidence: str,
) -> tuple[HealthSignal, float]:
    normalized = max(0.0, min(1.0, float(fraction)))
    if normalized >= 0.999:
        state = "Healthy"
        severity = "Informational"
        explanation = f"{definition.name} is in the expected protected state."
    elif normalized <= 0.001:
        state = "Attention"
        severity = _signal_severity(definition.signal_id)
        explanation = f"{definition.name} is not in the expected protected state."
    else:
        state = "Partial"
        severity = _signal_severity(definition.signal_id, partial=True)
        explanation = f"{definition.name} provides partial protection or needs maintenance."
    return (
        HealthSignal(
            signal_id=definition.signal_id,
            domain_id=definition.domain_id,
            name=definition.name,
            source=source,
            observed_at=observed_at,
            state=state,
            score_contribution=round(definition.weight * normalized, 2),
            weight=definition.weight,
            known=True,
            applicable=True,
            severity=severity,
            explanation=explanation,
            recommended_action=definition.recommendation,
            why_this_matters=definition.why,
            evidence=evidence,
            action_id=definition.action_id,
        ),
        normalized,
    )


def _gap_signal(
    definition: _SignalDefinition,
    state: str,
    source: str,
    observed_at: str,
    explanation: str,
    *,
    applicable: bool = True,
    evidence: str = "No reliable current value was available.",
) -> tuple[HealthSignal, None]:
    return (
        HealthSignal(
            signal_id=definition.signal_id,
            domain_id=definition.domain_id,
            name=definition.name,
            source=source,
            observed_at=observed_at,
            state=state,
            score_contribution=0.0,
            weight=definition.weight,
            known=False,
            applicable=applicable,
            severity="Informational",
            explanation=explanation,
            recommended_action=definition.recommendation,
            why_this_matters=definition.why,
            evidence=evidence,
            action_id=definition.action_id,
        ),
        None,
    )


def _setting_health_fraction(
    signal_id: str,
    setting: PostureSetting,
    now: datetime,
) -> float | None:
    value = setting.value
    if signal_id in {
        "device.memory_integrity",
        "device.lsa_protection",
        "device.virtualization_based_security",
    }:
        if isinstance(value, Mapping):
            running = value.get("running")
            configured = value.get("configured")
            if running is True:
                return 1.0
            if running is False:
                return 0.0
            if signal_id == "device.lsa_protection":
                return None  # Saved configuration is not runtime protection evidence.
            if configured is False:
                return 0.0
            return None
        return 0.0 if value is False else None
    if signal_id == "defender.controlled_folder_access":
        if isinstance(value, Mapping):
            mode = str(value.get("mode", "")).casefold()
            if mode in {"enabled", "block", "1"}:
                return 1.0
            if mode in {"audit", "auditmode", "2"}:
                return 0.5
            if mode in {"disabled", "off", "0"}:
                return 0.0
        boolean = _coerce_bool(value)
        return None if boolean is None else (1.0 if boolean else 0.0)
    if signal_id == "device.os_volume_encryption":
        if not isinstance(value, Mapping):
            return None
        protected = _coerce_bool(
            value.get("protection_on", value.get("ProtectionOn"))
        )
        if protected is None:
            status = str(
                value.get("protection_status", value.get("ProtectionStatus", ""))
            ).strip().casefold()
            if status in {"on", "1", "protectionon"}:
                protected = True
            elif status in {"off", "0", "protectionoff"}:
                protected = False
        if protected is False:
            return 0.0
        if protected is None:
            return None
        percentage = _coerce_float(
            value.get("encryption_percentage", value.get("EncryptionPercentage"))
        )
        volume_status = str(
            value.get("volume_status", value.get("VolumeStatus", ""))
        ).casefold()
        if percentage is not None and percentage < 100:
            return max(0.0, min(1.0, percentage / 100.0))
        if volume_status and "fullyencrypted" not in volume_status.replace(" ", ""):
            return 0.5
        return 1.0
    if signal_id == "maintenance.windows_update":
        if not isinstance(value, Mapping):
            return None
        pending = _coerce_int(
            value.get("pending_count", value.get("PendingCount"))
        )
        if pending is None:
            return None
        if pending == 0:
            return 1.0
        if pending <= 5:
            return 0.75
        if pending <= 20:
            return 0.4
        return 0.0
    if signal_id == "maintenance.pending_restart":
        pending = _coerce_bool(value)
        return None if pending is None else (0.0 if pending else 1.0)
    if signal_id == "defender.security_intelligence":
        if not isinstance(value, Mapping):
            return None
        age = _coerce_float(value.get("age_days"))
        if age is None:
            updated = _parse_datetime(
                str(value.get("updated_at", value.get("last_updated", "")))
            )
            if updated is None:
                return None
            age = max(0.0, (now - updated).total_seconds() / 86400.0)
        if age <= 1:
            return 1.0
        if age <= 3:
            return 0.75
        if age <= 7:
            return 0.4
        return 0.0
    if signal_id == "defender.scan_history":
        if not isinstance(value, Mapping):
            return None
        ages = [
            _coerce_float(value.get(name))
            for name in ("QuickScanAge", "FullScanAge", "quick_scan_age", "full_scan_age")
        ]
        known_ages = [item for item in ages if item is not None and item >= 0]
        if known_ages:
            age = min(known_ages)
        else:
            dates = [
                _parse_datetime(str(value.get(name, "")))
                for name in (
                    "QuickScanEndTime",
                    "QuickScanStartTime",
                    "FullScanEndTime",
                    "FullScanStartTime",
                )
            ]
            known_dates = [item for item in dates if item is not None]
            if not known_dates:
                return 0.0
            age = max(0.0, (now - max(known_dates)).total_seconds() / 86400.0)
        if age <= 7:
            return 1.0
        if age <= 14:
            return 0.75
        if age <= 30:
            return 0.4
        return 0.0
    boolean = _coerce_bool(value)
    if boolean is not None:
        return 1.0 if boolean else 0.0
    if setting.state is SettingState.ENABLED:
        return 1.0
    if setting.state in {SettingState.DISABLED, SettingState.NOT_CONFIGURED}:
        return 0.0
    return None


def _setting_is_known(setting: PostureSetting) -> bool:
    return setting.state not in {
        SettingState.UNKNOWN,
        SettingState.UNAVAILABLE,
        SettingState.NOT_APPLICABLE,
    }


def _setting_evidence(setting: PostureSetting) -> str:
    value = setting.value
    if isinstance(value, Mapping):
        selected: list[str] = []
        for key in (
            "mode",
            "version",
            "updated_at",
            "age_days",
            "pending_count",
            "last_successful_update",
            "protection_status",
            "volume_status",
            "encryption_percentage",
            "configured",
            "running",
        ):
            if key in value and value[key] not in (None, ""):
                selected.append(f"{key.replace('_', ' ')}={value[key]}")
        value_text = ", ".join(selected) if selected else str(dict(value))
    elif isinstance(value, list):
        value_text = f"{len(value)} item(s)"
    elif value is None:
        value_text = "not available"
    else:
        value_text = str(value)
    return f"{setting.name}: {value_text}; source {setting.source}."


def _endpoint_signal_value(
    signal_id: str,
    endpoint: Mapping[str, Any] | None,
    now: datetime,
    stale_after: timedelta,
) -> tuple[bool, str, str] | None:
    if endpoint is None or signal_id not in {
        "defender.antivirus_enabled",
        "defender.real_time_protection",
    }:
        return None
    generated_at = str(endpoint.get("generated_at", ""))
    observed = _parse_datetime(generated_at)
    if observed is None or now - observed > stale_after:
        return None
    defender = endpoint.get("defender", {})
    if not isinstance(defender, Mapping) or str(defender.get("status", "")).casefold() != "collected":
        return None
    field = (
        "AntivirusEnabled"
        if signal_id == "defender.antivirus_enabled"
        else "RealTimeProtectionEnabled"
    )
    value = _coerce_bool(defender.get(field))
    if value is None:
        return None
    return value, "endpoint-readiness:defender", _iso(observed)


def _active_antivirus_provider(
    provider_setting: PostureSetting | None,
    signals: Sequence[HealthSignal],
    posture_stale: bool,
    endpoint: Mapping[str, Any] | None,
    now: datetime,
    stale_after: timedelta,
) -> bool | None:
    if provider_setting is not None and not posture_stale and _setting_is_known(provider_setting):
        providers = provider_setting.value
        if isinstance(providers, list):
            if not providers:
                return False
            explicit: list[bool] = []
            decoded: list[bool] = []
            for provider in providers:
                if not isinstance(provider, Mapping):
                    continue
                active = _coerce_bool(
                    provider.get("active", provider.get("enabled"))
                )
                if active is not None:
                    explicit.append(active)
                    continue
                state = _coerce_int(
                    provider.get("product_state", provider.get("productState"))
                )
                if state is not None:
                    state_byte = (state >> 8) & 0xFF
                    if state_byte in {0x10, 0x11}:
                        decoded.append(True)
                    elif state_byte in {0x00, 0x01}:
                        decoded.append(False)
            if any(explicit) or any(decoded):
                return True
            if explicit and not any(explicit):
                return False
            if decoded and not any(decoded):
                return False
    antivirus_signal = next(
        (
            item
            for item in signals
            if item.signal_id == "defender.antivirus_enabled" and item.known
        ),
        None,
    )
    if antivirus_signal is not None and antivirus_signal.state == "Healthy":
        return True
    fallback = _endpoint_signal_value(
        "defender.antivirus_enabled", endpoint, now, stale_after
    )
    if fallback is not None and fallback[0]:
        return True
    return None


def _safety_cap_deductions(
    signals: Sequence[HealthSignal],
    threat_items: Sequence[_ThreatItem],
    active_provider: bool | None,
    uncapped_score: int | None,
    observed_at: str,
) -> tuple[HealthDeduction, ...]:
    if uncapped_score is None:
        return ()
    by_id = {item.signal_id: item for item in signals}
    candidates: list[tuple[int, str, str, str, str, str]] = []
    antivirus = by_id.get("defender.antivirus_enabled")
    realtime = by_id.get("defender.real_time_protection")
    if (
        antivirus is not None
        and antivirus.known
        and antivirus.state != "Healthy"
    ) or (
        realtime is not None
        and realtime.known
        and realtime.state != "Healthy"
    ):
        candidates.append(
            (
                39,
                "cap.defender_primary",
                "Critical",
                "Defender Antivirus or real-time protection is known disabled, so the overall score is capped at 39.",
                "Review Virus & threat protection before relying on other reassuring results.",
                "windows_security",
            )
        )
    if active_provider is False:
        candidates.append(
            (
                29,
                "cap.no_active_antivirus",
                "Critical",
                "No active antivirus provider is known, so the overall score is capped at 29.",
                "Open Windows Security and confirm that a trusted antivirus provider is active.",
                "windows_security",
            )
        )
    if any(item.severity == "Critical" for item in threat_items):
        candidates.append(
            (
                49,
                "cap.unresolved_critical",
                "Critical",
                "Active unresolved Critical evidence caps the overall score at 49.",
                "Review the Critical evidence and record an evidence-based outcome.",
                "",
            )
        )
    secure_boot = by_id.get("device.secure_boot")
    public_firewall = by_id.get("firewall.public")
    disabled_boundary = (
        secure_boot is not None
        and secure_boot.known
        and secure_boot.state != "Healthy"
    ) or (
        public_firewall is not None
        and public_firewall.known
        and public_firewall.state != "Healthy"
    )
    if disabled_boundary:
        candidates.append(
            (
                69,
                "cap.boundary_control",
                "High",
                "Secure Boot or the Public firewall is known disabled, so the overall score is capped at 69.",
                "Review the affected boundary control and its current Windows evidence.",
                (
                    "windows_security"
                    if public_firewall is not None
                    and public_firewall.known
                    and public_firewall.state != "Healthy"
                    else "windows_security"
                ),
            )
        )
    deductions = [
        HealthDeduction(
            deduction_id=_stable_id(signal_id, cap, explanation),
            domain_id="overall",
            signal_id=signal_id,
            source="health-engine:safety-cap",
            observed_at=observed_at,
            state="Safety cap",
            points=float(max(0, uncapped_score - cap)),
            score_contribution=-float(max(0, uncapped_score - cap)),
            severity=severity,
            explanation=explanation,
            recommended_action=recommendation,
            why_this_matters="Safety caps prevent a reassuring average from hiding a decisive weakness.",
            evidence=explanation,
            action_id=action_id,
            safety_cap=cap,
        )
        for cap, signal_id, severity, explanation, recommendation, action_id in candidates
    ]
    return tuple(sorted(deductions, key=_deduction_sort_key))


def _unresolved_threat_items(
    workspace: object | None,
    now: datetime,
) -> tuple[_ThreatItem, ...]:
    if workspace is None:
        return ()
    triage = _field(workspace, "triage", default={})
    records = triage.values() if isinstance(triage, Mapping) else triage or ()
    evidence_map = _field(workspace, "evidence", default={})
    evidence_map = evidence_map if isinstance(evidence_map, Mapping) else {}
    selected: dict[str, _ThreatItem] = {}
    for record in records:
        status = _triage_status(workspace, record)
        if status not in UNRESOLVED_STATUSES:
            continue
        evidence_ids = [
            str(item)
            for item in (_field(record, "evidence_ids", default=()) or ())
            if str(item)
        ]
        observations = [
            _parse_datetime(
                str(_field(evidence_map.get(evidence_id), "observed_at", default=""))
            )
            for evidence_id in evidence_ids
            if evidence_id in evidence_map
        ]
        known_observations = [item for item in observations if item is not None]
        observed = (
            max(known_observations)
            if known_observations
            else _parse_datetime(str(_field(record, "created_at", default="")))
        )
        if observed is None or now - observed > THREAT_WINDOW:
            continue
        severity = _normalize_severity(
            str(_field(record, "risk_level", default="Low"))
        )
        points = THREAT_POINTS[severity]
        record_id = str(_field(record, "id", default=""))
        key = evidence_ids[0] if evidence_ids else record_id
        item = _ThreatItem(
            key=key,
            record_id=record_id,
            title=str(_field(record, "title", default="Evidence requiring review")),
            severity=severity,
            points=points,
            observed_at=_iso(observed),
            status=status,
            source=str(_field(record, "source", default="workspace:triage")),
            evidence=(
                f"Triage {record_id or key}: status {status}, severity {severity}, "
                f"observed {_iso(observed)}."
            ),
        )
        previous = selected.get(key)
        if previous is None or (
            item.points,
            item.observed_at,
        ) > (
            previous.points,
            previous.observed_at,
        ):
            selected[key] = item
    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (-item.points, item.observed_at, item.key),
        )
    )


def _triage_status(workspace: object, record: object) -> str:
    display = getattr(workspace, "triage_display_status", None)
    if callable(display):
        try:
            status = str(display(record))
            if status:
                return status
        except Exception:
            pass
    return str(_field(record, "status", default="New"))


def _source_state_hash(
    signals: Sequence[HealthSignal],
    threat_deductions: Sequence[HealthDeduction],
    safety_deductions: Sequence[HealthDeduction],
    active_provider: bool | None,
    defender_events: Iterable[object],
) -> str:
    event_ids = sorted(
        {
            str(_field(item, "id", "event_id", default=""))
            for item in defender_events
            if str(_field(item, "id", "event_id", default=""))
        }
    )
    payload = {
        "schema": "ironshield.health.source-state.v1",
        "signals": [
            {
                "id": item.signal_id,
                "state": item.state,
                "known": item.known,
                "applicable": item.applicable,
                "score_contribution": item.score_contribution,
                "weight": item.weight,
                "evidence": item.evidence,
            }
            for item in signals
        ],
        "threat_deductions": [
            {
                "id": item.deduction_id,
                "points": item.points,
                "state": item.state,
                "severity": item.severity,
                "observed_at": item.observed_at,
            }
            for item in threat_deductions
        ],
        "safety_caps": sorted(
            item.safety_cap
            for item in safety_deductions
            if item.safety_cap is not None
        ),
        "active_antivirus_provider": active_provider,
        "defender_event_ids": event_ids,
    }
    return canonical_hash(payload)


def _snapshot_is_stale(
    snapshot: PostureSnapshot | None,
    now: datetime,
    stale_after: timedelta,
) -> bool:
    if snapshot is None:
        return False
    observed = _parse_datetime(snapshot.collected_at)
    return observed is None or now - observed > stale_after


def _confidence_level(percent: float, known_weight: float) -> str:
    if known_weight <= 0:
        return "Not enough data"
    if percent >= 85:
        return "High"
    if percent >= 60:
        return "Medium"
    return "Low"


def _score_state(score: int) -> str:
    if score >= 90:
        return "Strong"
    if score >= 75:
        return "Good"
    if score >= 60:
        return "Needs attention"
    if score >= 40:
        return "At risk"
    return "High risk"


def _trend_direction(
    previous: HealthAssessment | None,
    current_score: int | None,
) -> str:
    if (
        previous is None
        or previous.overall_score is None
        or current_score is None
    ):
        return "No prior assessment"
    delta = current_score - previous.overall_score
    if delta >= 2:
        return "Improving"
    if delta <= -2:
        return "Declining"
    return "Stable"


def _signal_severity(signal_id: str, *, partial: bool = False) -> str:
    if partial:
        return "Medium"
    if signal_id in {
        "defender.antivirus_enabled",
        "defender.real_time_protection",
        "device.secure_boot",
        "firewall.public",
    }:
        return "Critical"
    if signal_id in {
        "defender.tamper_protection",
        "device.memory_integrity",
        "device.lsa_protection",
        "device.os_volume_encryption",
        "system.uac",
    }:
        return "High"
    if signal_id in {
        "maintenance.ironshield_broad_scan",
        "maintenance.pending_restart",
    }:
        return "Medium"
    return "Medium"


def _normalize_severity(value: str) -> str:
    normalized = value.strip().casefold()
    for severity in ("Critical", "High", "Medium", "Low"):
        if normalized == severity.casefold():
            return severity
    score = _coerce_int(value)
    if score is not None:
        if score >= 85:
            return "Critical"
        if score >= 55:
            return "High"
        if score >= 25:
            return "Medium"
    return "Low"


def _deduction_sort_key(item: HealthDeduction) -> tuple[int, int, float, str, str]:
    severity_rank = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1,
        "Informational": 0,
    }.get(item.severity, 0)
    return (
        0 if item.safety_cap is not None else 1,
        -severity_rank,
        -float(item.points),
        item.observed_at,
        item.deduction_id,
    )


def _stable_id(*parts: object) -> str:
    return canonical_hash([str(item) for item in parts])[:32]


def _parse_datetime(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc_datetime(value).replace(microsecond=0).isoformat()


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
    return dict(value) if isinstance(value, Mapping) else {}


def _coerce_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"true", "1", "enabled", "on", "yes"}:
            return True
        if normalized in {"false", "0", "disabled", "off", "no"}:
            return False
    return None


def _coerce_int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _coerce_float(value: object) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _enum_text(value: object) -> str:
    return str(value.value if isinstance(value, Enum) else value)
