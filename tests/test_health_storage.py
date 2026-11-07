from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ironshield.evidence import EvidenceItem
from ironshield.health.engine import HealthEngine
from ironshield.health.models import HealthAssessment
from ironshield.health.storage import HealthHistoryStorage
from ironshield.workspace import TriageRecord


NOW = datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)


def _assessment(
    score: int | None,
    generated_at: datetime,
    source_hash: str,
) -> HealthAssessment:
    state = "Not enough data" if score is None else "Good"
    return HealthAssessment.create(
        source_state_hash=source_hash,
        source="test",
        state=state,
        overall_score=score,
        uncapped_score=score,
        confidence_percent=80 if score is not None else 0,
        confidence_level="Medium" if score is not None else "Not enough data",
        health_label=state,
        trend_direction="Stable",
        known_weight=80 if score is not None else 0,
        applicable_weight=100,
        explanation="Fixture assessment.",
        recommended_action="Review fixture evidence.",
        domains=(),
        deductions=(),
        generated_at=generated_at.isoformat(),
        observed_at=generated_at.isoformat(),
    )


class _Workspace:
    def __init__(self) -> None:
        self.runs = {}
        self.triage = {}
        self.evidence = {}

    def triage_display_status(self, record) -> str:
        return record.status


class HealthHistoryStorageTests(unittest.TestCase):
    def test_append_deduplicates_identical_source_state_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            storage = HealthHistoryStorage(Path(temp))
            first = _assessment(80, NOW, "a" * 64)
            duplicate = _assessment(
                80,
                NOW + timedelta(minutes=5),
                "a" * 64,
            )
            self.assertTrue(storage.append(first))
            self.assertFalse(storage.append(duplicate))
            self.assertEqual(storage.list_assessments(), [first])

    def test_completed_check_persists_a_new_observation_of_unchanged_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            storage = HealthHistoryStorage(Path(temp))
            first = _assessment(80, NOW, "a" * 64)
            completed_check = _assessment(
                80,
                NOW + timedelta(minutes=5),
                "a" * 64,
            )

            self.assertTrue(storage.append(first))
            self.assertTrue(storage.append_completed_check(completed_check))
            self.assertFalse(storage.append_completed_check(completed_check))
            self.assertEqual(
                [item.assessment_id for item in storage.list_assessments()],
                [first.assessment_id, completed_check.assessment_id],
            )

    def test_corrupt_tail_is_quarantined_and_valid_prefix_remains_appendable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            storage = HealthHistoryStorage(Path(temp))
            first = _assessment(80, NOW, "a" * 64)
            second = _assessment(82, NOW + timedelta(hours=1), "b" * 64)
            storage.append(first)
            with storage.path.open("ab") as handle:
                handle.write(b'{"schema":"ironshield.health.v1","truncated":')

            records = storage.list_assessments()

            self.assertEqual(records, [first])
            self.assertTrue(storage.last_recovery.recovered)
            self.assertIsNotNone(storage.last_recovery.corrupt_path)
            self.assertTrue(storage.last_recovery.corrupt_path.exists())
            self.assertTrue(storage.append(second))
            self.assertEqual(storage.list_assessments(), [first, second])

    def test_daily_trend_uses_final_assessment_per_day_and_30_day_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            storage = HealthHistoryStorage(Path(temp))
            old = _assessment(50, NOW - timedelta(days=31), "0" * 64)
            morning = _assessment(70, NOW - timedelta(hours=2), "1" * 64)
            evening = _assessment(85, NOW - timedelta(hours=1), "2" * 64)
            yesterday = _assessment(75, NOW - timedelta(days=1), "3" * 64)
            for item in (old, yesterday, morning, evening):
                storage.append(item)

            trend = storage.daily_trend(
                days=30,
                now=NOW,
                local_timezone=timezone.utc,
            )

            self.assertEqual(len(trend), 2)
            self.assertEqual([item.score for item in trend], [75, 85])
            self.assertEqual(trend[-1].assessment_id, evening.assessment_id)

    def test_resolving_item_appends_next_state_without_deleting_history(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            storage = HealthHistoryStorage(Path(temp))
            workspace = _Workspace()
            evidence = EvidenceItem(
                id="evidence-critical",
                type="Fixture",
                source_run_id=None,
                title="Critical fixture",
                subject="fixture",
                normalized_subject="fixture",
                risk_score=90,
                risk_level="Critical",
                observed_at=(NOW - timedelta(days=1)).isoformat(),
            )
            record = TriageRecord(
                id="triage-critical",
                kind="Fixture",
                title="Critical fixture",
                subject="fixture",
                risk_score=90,
                risk_level="Critical",
                status="New",
                evidence_ids=[evidence.id],
                created_at=evidence.observed_at,
                updated_at=evidence.observed_at,
            )
            workspace.evidence[evidence.id] = evidence
            workspace.triage[record.id] = record
            engine = HealthEngine()
            before = engine.assess(
                posture_snapshot=None,
                endpoint_readiness=None,
                workspace=workspace,
                now=NOW,
            )
            storage.append(before)

            record.status = "Benign"
            after = engine.assess(
                posture_snapshot=None,
                endpoint_readiness=None,
                workspace=workspace,
                now=NOW + timedelta(minutes=1),
                previous=before,
            )
            storage.append(after)

            history = storage.list_assessments()
            self.assertEqual(len(history), 2)
            self.assertIn(49, before.applied_safety_caps)
            self.assertNotIn(49, after.applied_safety_caps)
            self.assertEqual(history[0].assessment_id, before.assessment_id)


if __name__ == "__main__":
    unittest.main()
