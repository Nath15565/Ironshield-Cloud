from __future__ import annotations

import unittest

from scripts.evaluate_pilot_readiness import evaluate


class PilotReadinessTests(unittest.TestCase):
    def test_ready_metrics_pass(self) -> None:
        clean = {"scanned_count": 0, "cached_count": 10_000, "total_count": 10_000, "flagged": []}
        pilot = {
            "pilot_days": 30,
            "enrolled_endpoints": 5,
            "scheduled_health_checks": 150,
            "successful_health_checks": 150,
            "remote_upgrade_attempts": 5,
            "remote_upgrade_successes": 5,
            "rollback_attempts": 5,
            "rollback_successes": 5,
        }
        self.assertEqual(evaluate(clean, pilot), [])

    def test_small_corpus_and_operational_incidents_block_graduation(self) -> None:
        blockers = evaluate(
            {"scanned_count": 3, "flagged": [{"risk_score": 75}]},
            {"pilot_days": 2, "enrolled_endpoints": 2, "defender_state_changes": 1},
        )
        self.assertTrue(any("Clean corpus" in blocker for blocker in blockers))
        self.assertTrue(any("Defender" in blocker for blocker in blockers))


if __name__ == "__main__":
    unittest.main()
