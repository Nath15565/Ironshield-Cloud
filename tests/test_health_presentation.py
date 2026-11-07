from __future__ import annotations

import unittest

from ironshield.health.models import (
    HealthAssessment,
    HealthDeduction,
    HealthDomainResult,
    HealthSignal,
    HealthTrendPoint,
)
from ironshield.health.presentation import (
    attention_detail,
    coverage_gap_detail,
    dashboard_state,
    recent_protection_activity,
    trend_chart_series,
)


def _deduction(
    deduction_id: str,
    severity: str,
    observed_at: str,
    *,
    cap: int | None = None,
) -> HealthDeduction:
    return HealthDeduction(
        deduction_id=deduction_id,
        domain_id="protection_configuration",
        signal_id=f"signal.{deduction_id}",
        source="fixture",
        observed_at=observed_at,
        state="Attention",
        points=10,
        score_contribution=-4,
        severity=severity,
        explanation=f"{deduction_id} needs review",
        recommended_action=f"Review {deduction_id}.",
        why_this_matters=f"{deduction_id} protects an important layer.",
        evidence=f"{deduction_id} is disabled in the fixture.",
        action_id="windows_security",
        safety_cap=cap,
    )


def _assessment(
    *,
    confidence: str = "Low",
    confidence_percent: float = 55,
    signals: tuple[HealthSignal, ...] = (),
) -> HealthAssessment:
    deductions = (
        _deduction("older-high", "High", "2026-07-01T00:00:00+00:00"),
        _deduction("newer-high", "High", "2026-07-20T00:00:00+00:00"),
        _deduction(
            "safety-cap",
            "Low",
            "2026-07-28T00:00:00+00:00",
            cap=69,
        ),
    )
    domain = HealthDomainResult(
        domain_id="protection_configuration",
        name="Protection configuration",
        weight_percent=40,
        source="health-engine",
        observed_at="2026-07-28T12:00:00+00:00",
        state="Needs attention",
        score=70,
        score_contribution=28,
        coverage_percent=80,
        known_weight=80,
        applicable_weight=100,
        explanation="Protection configuration score 70/100.",
        recommended_action="Review the strongest deduction.",
        signals=signals,
        deductions=deductions,
    )
    return HealthAssessment.create(
        source_state_hash="a" * 64,
        source="fixture",
        state="Needs attention",
        overall_score=69,
        uncapped_score=76,
        confidence_percent=confidence_percent,
        confidence_level=confidence,
        health_label="Needs attention",
        trend_direction="Declining",
        known_weight=confidence_percent,
        applicable_weight=100,
        explanation="Fixture dashboard assessment.",
        recommended_action="Review the strongest deduction.",
        domains=(domain,),
        deductions=deductions,
        applied_safety_caps=(69,),
        generated_at="2026-07-28T12:00:00+00:00",
    )


class HealthPresentationTests(unittest.TestCase):
    def test_dashboard_labels_domain_cards_trend_and_low_confidence(self) -> None:
        assessment = _assessment()
        trend = (
            HealthTrendPoint(
                date="2026-07-27",
                assessment_id="previous",
                source="fixture",
                observed_at="2026-07-27T12:00:00+00:00",
                state="Good",
                score=80,
                score_contribution=80,
                confidence_percent=70,
                confidence_level="Medium",
                explanation="Previous point.",
                recommended_action="Continue monitoring.",
            ),
        )
        state = dashboard_state(assessment, trend)
        self.assertEqual(state.score_text, "69")
        self.assertIn("Low confidence", state.confidence_text)
        self.assertTrue(state.low_confidence)
        self.assertEqual(state.trend_text, "Declining")
        self.assertEqual(state.domain_cards[0].score_text, "70")
        self.assertEqual(state.domain_cards[0].coverage_text, "80% coverage")
        self.assertEqual(state.trend_points, trend)
        self.assertIn("Not enough current coverage", state.daily_answer.overall_text)
        self.assertIn("safety-cap needs review", state.daily_answer.attention_text)
        self.assertIn("observed 2026-07-28T00:00:00+00:00", state.daily_answer.attention_text)
        self.assertIn("safety-cap protects an important layer", state.daily_answer.why_text)
        self.assertIn("Review safety-cap", state.daily_answer.next_step_text)
        self.assertIn("only navigates", state.daily_answer.next_step_text)
        self.assertIn("55% weighted coverage", state.daily_answer.evidence_text)

    def test_attention_is_ordered_by_cap_then_severity_then_age(self) -> None:
        items = dashboard_state(_assessment()).attention_items
        self.assertEqual(
            [item.deduction_id for item in items],
            ["safety-cap", "older-high", "newer-high"],
        )

    def test_coverage_gaps_follow_scored_deductions_and_remain_actionable(self) -> None:
        signal = HealthSignal(
            signal_id="device.os_volume_encryption",
            domain_id="protection_configuration",
            name="OS-volume encryption",
            source="powershell:bitlocker_os_volume",
            observed_at="2026-07-10T00:00:00+00:00",
            state="Permission limited",
            score_contribution=0,
            weight=20,
            known=False,
            applicable=True,
            severity="Informational",
            explanation="Windows did not expose BitLocker state.",
            recommended_action="Review Device encryption.",
            why_this_matters="Encryption reduces data exposure after device loss.",
            evidence="BitLocker provider returned access denied.",
            action_id="device_encryption",
        )
        state = dashboard_state(_assessment(signals=(signal,)))
        self.assertEqual(
            [item.deduction_id for item in state.attention_items],
            [
                "safety-cap",
                "older-high",
                "newer-high",
                "coverage:device.os_volume_encryption",
            ],
        )
        gap = state.attention_items[-1]
        self.assertEqual(gap.priority, "Coverage gap")
        self.assertEqual(gap.action_id, "device_encryption")
        self.assertIn("Current evidence:", gap.detail)
        self.assertIn("55% weighted coverage", state.defense_layers[-1].detail)
        self.assertIn("Why this matters:", coverage_gap_detail(signal))
        self.assertIn("1 permission-limited", state.daily_answer.evidence_text)
        self.assertIn("OS-volume encryption", state.daily_answer.evidence_text)

    def test_recommendation_detail_contains_required_explanations(self) -> None:
        detail = attention_detail(
            _deduction(
                "defender",
                "Critical",
                "2026-07-28T00:00:00+00:00",
                cap=39,
            )
        )
        for label in (
            "Why this matters:",
            "Current evidence:",
            "Last observation:",
            "Recommended action:",
            "What opening the Windows page will do:",
        ):
            self.assertIn(label, detail)

    def test_keyboard_order_includes_every_dashboard_action_and_queue(self) -> None:
        state = dashboard_state(_assessment(confidence="High", confidence_percent=90))
        self.assertFalse(state.low_confidence)
        self.assertEqual(len(state.quick_actions), 5)
        self.assertEqual(
            state.keyboard_order,
            (
                "health_run_full_check",
                "health_scan_downloads",
                "health_review_findings",
                "health_collect_posture",
                "health_open_windows_security",
                "health_attention_tree",
                "health_attention_open",
            ),
        )

    def test_empty_dashboard_never_presents_missing_data_as_zero(self) -> None:
        state = dashboard_state(None)
        self.assertEqual(state.score_text, "--")
        self.assertEqual(state.confidence_text, "Not enough data")
        self.assertTrue(state.low_confidence)
        self.assertIn("broadly okay", state.daily_answer.overall_text)
        self.assertIn("read-only snapshot", state.daily_answer.attention_text)
        self.assertIn("will not change Windows settings", state.daily_answer.next_step_text)

    def test_trend_series_preserves_confidence_when_score_is_unavailable(self) -> None:
        point = HealthTrendPoint(
            date="2026-07-28",
            assessment_id="gap-only",
            source="fixture",
            observed_at="2026-07-28T12:00:00+00:00",
            state="Not enough data",
            score=None,
            score_contribution=0,
            confidence_percent=35,
            confidence_level="Low",
            explanation="Coverage-only point.",
            recommended_action="Collect posture.",
        )
        scores, confidence = trend_chart_series((point,))
        self.assertEqual(scores, (None,))
        self.assertEqual(confidence, (35,))

    def test_recent_activity_includes_defender_events_and_broad_scans(self) -> None:
        rows = recent_protection_activity(
            _assessment(),
            actions=(
                {
                    "timestamp": "2026-07-28T11:30:00+00:00",
                    "action_type": "triage_status",
                    "new_value": "Reviewing",
                },
            ),
            evidence=(
                {
                    "type": "Timeline",
                    "observed_at": "2026-07-28T11:45:00+00:00",
                    "title": "Defender ASR Block",
                    "reason_summary": "Defender blocked an ASR action.",
                    "risk_level": "Medium",
                    "metadata": {"protection_control_event": True},
                },
                {
                    "type": "PostureChange",
                    "observed_at": "2026-07-28T11:40:00+00:00",
                    "title": "Firewall changed",
                    "risk_level": "High",
                },
            ),
            runs=(
                {
                    "kind": "scan",
                    "status": "Completed",
                    "finished_at": "2026-07-28T11:50:00+00:00",
                    "metadata": {"scan_scope": "folder"},
                    "summary": {"scanned_count": 25, "suspicious_count": 1},
                },
                {
                    "kind": "scan",
                    "status": "Completed",
                    "finished_at": "2026-07-28T11:55:00+00:00",
                    "metadata": {"scan_scope": "watcher"},
                },
            ),
        )
        kinds = [item.kind for item in rows]
        self.assertIn("Health score", kinds)
        self.assertIn("Defender protection", kinds)
        self.assertIn("Posture change", kinds)
        self.assertIn("Broad scan", kinds)
        self.assertNotIn("Watcher scan", " ".join(item.detail for item in rows))
        broad_scan = next(item for item in rows if item.kind == "Broad scan")
        self.assertIn("25 file(s) scanned", broad_scan.detail)


if __name__ == "__main__":
    unittest.main()
