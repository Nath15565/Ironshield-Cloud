from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from ..models import utc_now_iso
from ..posture.canonical import canonical_hash


HEALTH_ASSESSMENT_SCHEMA = "ironshield.health.v1"


@dataclass(frozen=True)
class HealthSignal:
    signal_id: str
    domain_id: str
    name: str
    source: str
    observed_at: str
    state: str
    score_contribution: float
    weight: float
    known: bool
    applicable: bool
    severity: str
    explanation: str
    recommended_action: str
    why_this_matters: str
    evidence: str
    action_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "domain_id": self.domain_id,
            "name": self.name,
            "source": self.source,
            "observed_at": self.observed_at,
            "state": self.state,
            "score_contribution": float(self.score_contribution),
            "weight": float(self.weight),
            "known": self.known,
            "applicable": self.applicable,
            "severity": self.severity,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "why_this_matters": self.why_this_matters,
            "evidence": self.evidence,
            "action_id": self.action_id,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HealthSignal":
        return cls(
            signal_id=str(value.get("signal_id", "")),
            domain_id=str(value.get("domain_id", "")),
            name=str(value.get("name", "")),
            source=str(value.get("source", "")),
            observed_at=str(value.get("observed_at", "")),
            state=str(value.get("state", "Unknown")),
            score_contribution=float(value.get("score_contribution", 0.0)),
            weight=float(value.get("weight", 0.0)),
            known=bool(value.get("known", False)),
            applicable=bool(value.get("applicable", True)),
            severity=str(value.get("severity", "Informational")),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
            why_this_matters=str(value.get("why_this_matters", "")),
            evidence=str(value.get("evidence", "")),
            action_id=str(value.get("action_id", "")),
        )


@dataclass(frozen=True)
class HealthDeduction:
    deduction_id: str
    domain_id: str
    signal_id: str
    source: str
    observed_at: str
    state: str
    points: float
    score_contribution: float
    severity: str
    explanation: str
    recommended_action: str
    why_this_matters: str
    evidence: str
    action_id: str = ""
    safety_cap: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "deduction_id": self.deduction_id,
            "domain_id": self.domain_id,
            "signal_id": self.signal_id,
            "source": self.source,
            "observed_at": self.observed_at,
            "state": self.state,
            "points": float(self.points),
            "score_contribution": float(self.score_contribution),
            "severity": self.severity,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "why_this_matters": self.why_this_matters,
            "evidence": self.evidence,
            "action_id": self.action_id,
            "safety_cap": self.safety_cap,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HealthDeduction":
        cap = value.get("safety_cap")
        return cls(
            deduction_id=str(value.get("deduction_id", "")),
            domain_id=str(value.get("domain_id", "")),
            signal_id=str(value.get("signal_id", "")),
            source=str(value.get("source", "")),
            observed_at=str(value.get("observed_at", "")),
            state=str(value.get("state", "Attention")),
            points=float(value.get("points", 0.0)),
            score_contribution=float(value.get("score_contribution", 0.0)),
            severity=str(value.get("severity", "Informational")),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
            why_this_matters=str(value.get("why_this_matters", "")),
            evidence=str(value.get("evidence", "")),
            action_id=str(value.get("action_id", "")),
            safety_cap=int(cap) if cap is not None else None,
        )


@dataclass(frozen=True)
class HealthDomainResult:
    domain_id: str
    name: str
    weight_percent: float
    source: str
    observed_at: str
    state: str
    score: int | None
    score_contribution: float
    coverage_percent: float
    known_weight: float
    applicable_weight: float
    explanation: str
    recommended_action: str
    signals: tuple[HealthSignal, ...]
    deductions: tuple[HealthDeduction, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_id": self.domain_id,
            "name": self.name,
            "weight_percent": float(self.weight_percent),
            "source": self.source,
            "observed_at": self.observed_at,
            "state": self.state,
            "score": self.score,
            "score_contribution": float(self.score_contribution),
            "coverage_percent": float(self.coverage_percent),
            "known_weight": float(self.known_weight),
            "applicable_weight": float(self.applicable_weight),
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "signals": [item.to_dict() for item in self.signals],
            "deductions": [item.to_dict() for item in self.deductions],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HealthDomainResult":
        raw_score = value.get("score")
        return cls(
            domain_id=str(value.get("domain_id", "")),
            name=str(value.get("name", "")),
            weight_percent=float(value.get("weight_percent", 0.0)),
            source=str(value.get("source", "")),
            observed_at=str(value.get("observed_at", "")),
            state=str(value.get("state", "Unknown")),
            score=int(raw_score) if raw_score is not None else None,
            score_contribution=float(value.get("score_contribution", 0.0)),
            coverage_percent=float(value.get("coverage_percent", 0.0)),
            known_weight=float(value.get("known_weight", 0.0)),
            applicable_weight=float(value.get("applicable_weight", 0.0)),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
            signals=tuple(
                HealthSignal.from_dict(item)
                for item in value.get("signals", ())
                if isinstance(item, Mapping)
            ),
            deductions=tuple(
                HealthDeduction.from_dict(item)
                for item in value.get("deductions", ())
                if isinstance(item, Mapping)
            ),
        )


@dataclass(frozen=True)
class HealthTrendPoint:
    date: str
    assessment_id: str
    source: str
    observed_at: str
    state: str
    score: int | None
    score_contribution: float
    confidence_percent: float
    confidence_level: str
    explanation: str
    recommended_action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "date": self.date,
            "assessment_id": self.assessment_id,
            "source": self.source,
            "observed_at": self.observed_at,
            "state": self.state,
            "score": self.score,
            "score_contribution": float(self.score_contribution),
            "confidence_percent": float(self.confidence_percent),
            "confidence_level": self.confidence_level,
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HealthTrendPoint":
        raw_score = value.get("score")
        return cls(
            date=str(value.get("date", "")),
            assessment_id=str(value.get("assessment_id", "")),
            source=str(value.get("source", "")),
            observed_at=str(value.get("observed_at", "")),
            state=str(value.get("state", "Unknown")),
            score=int(raw_score) if raw_score is not None else None,
            score_contribution=float(value.get("score_contribution", 0.0)),
            confidence_percent=float(value.get("confidence_percent", 0.0)),
            confidence_level=str(value.get("confidence_level", "Not enough data")),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
        )


@dataclass(frozen=True)
class HealthAssessment:
    assessment_id: str
    source_state_hash: str
    generated_at: str
    source: str
    observed_at: str
    state: str
    overall_score: int | None
    uncapped_score: int | None
    score_contribution: float
    confidence_percent: float
    confidence_level: str
    health_label: str
    trend_direction: str
    known_weight: float
    applicable_weight: float
    explanation: str
    recommended_action: str
    domains: tuple[HealthDomainResult, ...]
    deductions: tuple[HealthDeduction, ...]
    applied_safety_caps: tuple[int, ...] = ()
    schema: str = HEALTH_ASSESSMENT_SCHEMA

    @classmethod
    def create(
        cls,
        *,
        source_state_hash: str,
        source: str,
        state: str,
        overall_score: int | None,
        uncapped_score: int | None,
        confidence_percent: float,
        confidence_level: str,
        health_label: str,
        trend_direction: str,
        known_weight: float,
        applicable_weight: float,
        explanation: str,
        recommended_action: str,
        domains: Iterable[HealthDomainResult],
        deductions: Iterable[HealthDeduction],
        applied_safety_caps: Iterable[int] = (),
        generated_at: str | None = None,
        observed_at: str | None = None,
    ) -> "HealthAssessment":
        timestamp = generated_at or utc_now_iso()
        observation = observed_at or timestamp
        ordered_domains = tuple(domains)
        ordered_deductions = tuple(deductions)
        caps = tuple(sorted({int(item) for item in applied_safety_caps}))
        normalized_score = (
            max(0, min(100, int(overall_score)))
            if overall_score is not None
            else None
        )
        normalized_uncapped = (
            max(0, min(100, int(uncapped_score)))
            if uncapped_score is not None
            else None
        )
        unsigned = {
            "schema": HEALTH_ASSESSMENT_SCHEMA,
            "source_state_hash": source_state_hash,
            "generated_at": timestamp,
            "source": source,
            "observed_at": observation,
            "state": state,
            "overall_score": normalized_score,
            "uncapped_score": normalized_uncapped,
            "score_contribution": float(normalized_score or 0),
            "confidence_percent": float(
                round(max(0.0, min(100.0, confidence_percent)), 2)
            ),
            "confidence_level": confidence_level,
            "health_label": health_label,
            "trend_direction": trend_direction,
            "known_weight": round(float(known_weight), 4),
            "applicable_weight": round(float(applicable_weight), 4),
            "explanation": explanation,
            "recommended_action": recommended_action,
            "domains": [item.to_dict() for item in ordered_domains],
            "deductions": [item.to_dict() for item in ordered_deductions],
            "applied_safety_caps": list(caps),
        }
        return cls(
            assessment_id=canonical_hash(unsigned),
            source_state_hash=str(source_state_hash),
            generated_at=timestamp,
            source=str(source),
            observed_at=observation,
            state=str(state),
            overall_score=normalized_score,
            uncapped_score=normalized_uncapped,
            score_contribution=float(normalized_score or 0),
            confidence_percent=unsigned["confidence_percent"],
            confidence_level=str(confidence_level),
            health_label=str(health_label),
            trend_direction=str(trend_direction),
            known_weight=unsigned["known_weight"],
            applicable_weight=unsigned["applicable_weight"],
            explanation=str(explanation),
            recommended_action=str(recommended_action),
            domains=ordered_domains,
            deductions=ordered_deductions,
            applied_safety_caps=caps,
        )

    @property
    def signals(self) -> tuple[HealthSignal, ...]:
        return tuple(signal for domain in self.domains for signal in domain.signals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "assessment_id": self.assessment_id,
            "source_state_hash": self.source_state_hash,
            "generated_at": self.generated_at,
            "source": self.source,
            "observed_at": self.observed_at,
            "state": self.state,
            "overall_score": self.overall_score,
            "uncapped_score": self.uncapped_score,
            "score_contribution": float(self.score_contribution),
            "confidence_percent": float(self.confidence_percent),
            "confidence_level": self.confidence_level,
            "health_label": self.health_label,
            "trend_direction": self.trend_direction,
            "known_weight": float(self.known_weight),
            "applicable_weight": float(self.applicable_weight),
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "domains": [item.to_dict() for item in self.domains],
            "deductions": [item.to_dict() for item in self.deductions],
            "applied_safety_caps": list(self.applied_safety_caps),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HealthAssessment":
        if str(value.get("schema", "")) != HEALTH_ASSESSMENT_SCHEMA:
            raise ValueError("Unsupported health assessment schema.")
        raw_score = value.get("overall_score")
        raw_uncapped = value.get("uncapped_score")
        assessment = cls(
            assessment_id=str(value.get("assessment_id", "")),
            source_state_hash=str(value.get("source_state_hash", "")),
            generated_at=str(value.get("generated_at", "")),
            source=str(value.get("source", "")),
            observed_at=str(value.get("observed_at", value.get("generated_at", ""))),
            state=str(value.get("state", "Unknown")),
            overall_score=int(raw_score) if raw_score is not None else None,
            uncapped_score=int(raw_uncapped) if raw_uncapped is not None else None,
            score_contribution=float(value.get("score_contribution", raw_score or 0)),
            confidence_percent=float(value.get("confidence_percent", 0.0)),
            confidence_level=str(value.get("confidence_level", "Not enough data")),
            health_label=str(value.get("health_label", "Not enough data")),
            trend_direction=str(value.get("trend_direction", "No prior assessment")),
            known_weight=float(value.get("known_weight", 0.0)),
            applicable_weight=float(value.get("applicable_weight", 0.0)),
            explanation=str(value.get("explanation", "")),
            recommended_action=str(value.get("recommended_action", "")),
            domains=tuple(
                HealthDomainResult.from_dict(item)
                for item in value.get("domains", ())
                if isinstance(item, Mapping)
            ),
            deductions=tuple(
                HealthDeduction.from_dict(item)
                for item in value.get("deductions", ())
                if isinstance(item, Mapping)
            ),
            applied_safety_caps=tuple(int(item) for item in value.get("applied_safety_caps", ())),
        )
        if not assessment.assessment_id or not assessment.source_state_hash:
            raise ValueError("Health assessment is missing immutable identifiers.")
        unsigned = assessment.to_dict()
        unsigned.pop("assessment_id", None)
        if canonical_hash(unsigned) != assessment.assessment_id:
            raise ValueError("Health assessment ID does not match its immutable content.")
        return assessment
