from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ironshield.app import IronShieldApp
from ironshield.change_diary import (
    CHANGE_DIARY_SCHEMA,
    ChangeCategory,
    build_change_diary,
    latest_change_diary,
    project_change_diary,
)
from ironshield.evidence import CollectionRun
from ironshield.health.models import (
    HealthAssessment,
    HealthDeduction,
    HealthDomainResult,
    HealthSignal,
)
from ironshield.posture.models import PostureChange
from ironshield.timeline import build_timeline
from ironshield.workspace import WorkspaceStore


OLD_TIME = "2026-07-30T12:00:00+00:00"
NEW_TIME = "2026-07-31T12:00:00+00:00"


def _signal(
    signal_id: str,
    *,
    known: bool = True,
    state: str = "Healthy",
    severity: str = "Informational",
    observed_at: str = NEW_TIME,
) -> HealthSignal:
    return HealthSignal(
        signal_id=signal_id,
        domain_id="protection_configuration",
        name=signal_id.replace(".", " ").title(),
        source="Windows read-only posture",
        observed_at=observed_at,
        state=state,
        score_contribution=100.0 if known and state == "Healthy" else 0.0,
        weight=100.0,
        known=known,
        applicable=True,
        severity=severity,
        explanation=f"Observed {state}.",
        recommended_action="Open Windows Security and review the setting.",
        why_this_matters="This control helps preserve a Windows protection boundary.",
        evidence=f"Fixture state: {state}.",
        action_id="windows_security",
    )


def _deduction(signal: HealthSignal, severity: str = "High") -> HealthDeduction:
    return HealthDeduction(
        deduction_id=f"deduction:{signal.signal_id}:{signal.state}",
        domain_id=signal.domain_id,
        signal_id=signal.signal_id,
        source=signal.source,
        observed_at=signal.observed_at,
        state=signal.state,
        points=25.0,
        score_contribution=-25.0,
        severity=severity,
        explanation=f"{signal.name} needs review.",
        recommended_action=signal.recommended_action,
        why_this_matters=signal.why_this_matters,
        evidence=signal.evidence,
        action_id=signal.action_id,
    )


def _assessment(
    timestamp: str,
    signals: tuple[HealthSignal, ...],
    deductions: tuple[HealthDeduction, ...] = (),
) -> HealthAssessment:
    known_weight = sum(item.weight for item in signals if item.known and item.applicable)
    applicable_weight = sum(item.weight for item in signals if item.applicable)
    coverage = 100.0 * known_weight / applicable_weight if applicable_weight else 0.0
    domain = HealthDomainResult(
        domain_id="protection_configuration",
        name="Protection configuration",
        weight_percent=40.0,
        source="health-engine",
        observed_at=timestamp,
        state="Good" if known_weight else "Unknown",
        score=100 if known_weight and not deductions else (75 if known_weight else None),
        score_contribution=40.0 if known_weight and not deductions else 0.0,
        coverage_percent=coverage,
        known_weight=known_weight,
        applicable_weight=applicable_weight,
        explanation="Fixture health domain.",
        recommended_action="Review fixture evidence.",
        signals=signals,
        deductions=deductions,
    )
    score = 100 if known_weight and not deductions else (75 if known_weight else None)
    return HealthAssessment.create(
        source_state_hash=("a" if timestamp == OLD_TIME else "b") * 64,
        source="guided-check-final:fixture",
        state="Good" if score is not None else "Unknown",
        overall_score=score,
        uncapped_score=score,
        confidence_percent=coverage,
        confidence_level="High" if coverage >= 85 else "Not enough data",
        health_label="Broadly okay" if score is not None else "Not enough data",
        trend_direction="Stable",
        known_weight=known_weight,
        applicable_weight=applicable_weight,
        explanation="Fixture assessment.",
        recommended_action="Review fixture evidence.",
        domains=(domain,),
        deductions=deductions,
        generated_at=timestamp,
        observed_at=timestamp,
    )


def _session(session_id: str, timestamp: str) -> CollectionRun:
    steps = {
        name: {
            "status": "Done",
            "detail": "Fixture collector completed.",
            "observed_at": timestamp,
            "comparable": True,
            "fresh": True,
            "failed": False,
            "stale": False,
            "permission_limited": False,
            "limitations": [],
        }
        for name in ("scan", "startup", "process", "behavior", "posture", "health")
    }
    return CollectionRun(
        id=session_id,
        kind="guided_check",
        status="Completed",
        started_at=timestamp,
        finished_at=timestamp,
        summary={"trustworthy_health_baseline": True},
        metadata={
            "schema": "ironshield.guided-check.v1",
            "steps": steps,
            "domain_comparability": {name: True for name in steps},
            "health_assessment_id": f"health:{session_id}",
        },
    )


def _posture_change(
    change_id: str,
    setting_id: str,
    *,
    old_state: str,
    new_state: str,
    severity: str,
    direction: str,
) -> PostureChange:
    return PostureChange.from_dict(
        {
            "change_id": change_id,
            "detected_at": NEW_TIME,
            "snapshot_before_id": "1" * 64,
            "snapshot_after_id": "2" * 64,
            "setting_id": setting_id,
            "component": "Windows Security",
            "name": setting_id.replace(".", " ").title(),
            "change_type": "Modified",
            "old_state": old_state,
            "new_state": new_state,
            "old_value": old_state,
            "new_value": new_state,
            "source": "Windows read-only posture",
            "severity": severity,
            "direction": direction,
            "explanation": f"Observed {old_state} to {new_state}.",
            "recommended_action": "Open Windows Security and review the setting.",
        }
    )


class ChangeDiaryTests(unittest.TestCase):
    def test_previous_session_allows_equal_second_precision_boundary(self) -> None:
        prior = _session("session-old", OLD_TIME)
        current = _session("session-new", OLD_TIME)
        current.finished_at = ""
        current.status = "Reconciling"
        app = IronShieldApp.__new__(IronShieldApp)
        app.workspace = type("WorkspaceFixture", (), {"runs": {
            prior.id: prior,
            current.id: current,
        }})()

        selected = app._previous_comparable_guided_session(current.id, "health")

        self.assertIsNotNone(selected)
        assert selected is not None
        self.assertEqual(selected.id, prior.id)

    def test_first_completed_check_establishes_only_a_validated_baseline(self) -> None:
        current = _assessment(NEW_TIME, (_signal("defender.real_time_protection"),))

        diary = build_change_diary(
            current=current,
            current_session=_session("session-new", NEW_TIME),
        )

        self.assertFalse(diary.baseline_available)
        self.assertEqual(diary.items, ())
        self.assertIn("No prior completed Guided Check", diary.comparison_limitations[0])

    def test_posture_categories_keep_coverage_loss_non_definitive(self) -> None:
        previous_signals = (
            _signal("defender.real_time_protection", observed_at=OLD_TIME),
            _signal("maintenance.windows_update", observed_at=OLD_TIME),
            _signal("firewall.public", state="Attention", severity="High", observed_at=OLD_TIME),
        )
        current_signals = (
            _signal("defender.real_time_protection", state="Attention", severity="High"),
            _signal("maintenance.windows_update", known=False, state="Unavailable", severity="High"),
            _signal("firewall.public", state="Healthy"),
        )
        changes = (
            _posture_change(
                "degraded",
                "defender.real_time_protection",
                old_state="Enabled",
                new_state="Disabled",
                severity="High",
                direction="Degradation",
            ),
            _posture_change(
                "coverage-loss",
                "maintenance.windows_update",
                old_state="Configured",
                new_state="Unavailable",
                severity="High",
                direction="Degradation",
            ),
            _posture_change(
                "improved",
                "firewall.public",
                old_state="Disabled",
                new_state="Enabled",
                severity="High",
                direction="Positive Improvement",
            ),
        )

        diary = build_change_diary(
            current=_assessment(NEW_TIME, current_signals),
            current_session=_session("session-new", NEW_TIME),
            previous=_assessment(OLD_TIME, previous_signals),
            previous_session=_session("session-old", OLD_TIME),
            posture_changes=changes,
        )
        categories = {
            item.evidence_refs[0]: item.category
            for item in diary.items
            if item.kind == "Posture"
        }

        self.assertEqual(
            categories["degraded"],
            ChangeCategory.NEEDS_ATTENTION,
        )
        self.assertEqual(
            categories["coverage-loss"],
            ChangeCategory.WORTH_REVIEWING,
        )
        self.assertEqual(categories["improved"], ChangeCategory.EXPECTED)

    def test_unknown_high_health_deduction_is_worth_reviewing_not_attention(self) -> None:
        old = _signal("maintenance.windows_update", observed_at=OLD_TIME)
        unknown = _signal(
            "maintenance.windows_update",
            known=False,
            state="Unavailable",
            severity="High",
        )
        deduction = _deduction(unknown, "High")

        diary = build_change_diary(
            current=_assessment(NEW_TIME, (unknown,), (deduction,)),
            current_session=_session("session-new", NEW_TIME),
            previous=_assessment(OLD_TIME, (old,)),
            previous_session=_session("session-old", OLD_TIME),
        )

        self.assertTrue(diary.items)
        self.assertFalse(any(item.category is ChangeCategory.NEEDS_ATTENTION for item in diary.items))
        self.assertTrue(any(item.kind == "Coverage" for item in diary.items))

    def test_known_high_health_degradation_needs_attention(self) -> None:
        old = _signal("defender.antivirus_enabled", observed_at=OLD_TIME)
        degraded = _signal(
            "defender.antivirus_enabled",
            state="Attention",
            severity="High",
        )
        deduction = _deduction(degraded, "High")

        diary = build_change_diary(
            current=_assessment(NEW_TIME, (degraded,), (deduction,)),
            current_session=_session("session-new", NEW_TIME),
            previous=_assessment(OLD_TIME, (old,)),
            previous_session=_session("session-old", OLD_TIME),
        )

        attention = [
            item for item in diary.items
            if item.category is ChangeCategory.NEEDS_ATTENTION
        ]
        self.assertEqual(len(attention), 1)
        self.assertEqual(attention[0].kind, "Health")

    def test_projection_uses_workspace_v2_and_keeps_detail_searchable_not_duplicated(self) -> None:
        previous_signal = _signal("defender.real_time_protection", observed_at=OLD_TIME)
        current_signal = _signal(
            "defender.real_time_protection",
            state="Attention",
            severity="High",
        )
        diary = build_change_diary(
            current=_assessment(NEW_TIME, (current_signal,)),
            current_session=_session("session-new", NEW_TIME),
            previous=_assessment(OLD_TIME, (previous_signal,)),
            previous_session=_session("session-old", OLD_TIME),
            posture_changes=(
                _posture_change(
                    "degraded",
                    "defender.real_time_protection",
                    old_state="Enabled",
                    new_state="Disabled",
                    severity="High",
                    direction="Degradation",
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.json"
            store = WorkspaceStore(path)
            run = project_change_diary(store, diary)
            payload = json.loads(path.read_text(encoding="utf-8"))
            reloaded = WorkspaceStore(path)
            restored = latest_change_diary(reloaded)

            self.assertEqual(payload["schema"], "ironshield.workspace.v2")
            self.assertEqual(run.metadata["schema"], CHANGE_DIARY_SCHEMA)
            self.assertIsNotNone(restored)
            assert restored is not None
            self.assertEqual(restored.counts["Needs Attention"], 1)
            self.assertTrue(reloaded.search("real time protection"))
            general_ids = {entry.id for entry in reloaded.timeline_entries()}
            focused_ids = {
                entry.id
                for entry in build_timeline(
                    reloaded.runs.values(),
                    reloaded.evidence.values(),
                    run_ids=(run.id,),
                )
            }

        self.assertIn(f"run:{run.id}", general_ids)
        self.assertFalse(any(value.startswith("evidence:") for value in general_ids))
        self.assertTrue(any(value.startswith("evidence:") for value in focused_ids))


if __name__ == "__main__":
    unittest.main()
