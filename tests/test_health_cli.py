from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ironshield.cli import main
from ironshield.health.models import HealthAssessment


class HealthScoreCliTests(unittest.TestCase):
    def test_health_score_json_uses_new_schema_and_persists_history(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            status = {
                "schema": "ironshield.endpoint-status.v1",
                "generated_at": "2026-07-28T12:00:00+00:00",
                "healthy": True,
                "defender": {
                    "status": "collected",
                    "AntivirusEnabled": True,
                    "RealTimeProtectionEnabled": True,
                    "AMRunningMode": "Normal",
                },
                "storage": {"workspace_valid": True},
                "package_signature": {"status": "not-packaged"},
                "packaged": False,
            }
            output = io.StringIO()
            with patch("ironshield.cli.app_data_dir", return_value=root), patch(
                "ironshield.cli.endpoint_status",
                return_value=status,
            ), patch("ironshield.cli.prune_old_logs", return_value=0), patch(
                "ironshield.cli.log_operation"
            ), redirect_stdout(output):
                result = main(["health-score", "--json"])

            payload = json.loads(output.getvalue())
            self.assertEqual(result, 0)
            self.assertEqual(payload["schema"], "ironshield.health.v1")
            self.assertEqual(HealthAssessment.from_dict(payload).assessment_id, payload["assessment_id"])
            self.assertTrue((root / "health" / "assessments.jsonl").exists())

    def test_existing_health_json_contract_remains_unchanged(self) -> None:
        status = {
            "schema": "ironshield.endpoint-status.v1",
            "healthy": True,
            "app_version": "0.4.0",
            "policy": {},
            "storage": {"root": "fixture", "workspace_valid": True},
            "defender": {"status": "collected"},
            "package_signature": {"status": "not-packaged"},
            "packaged": False,
        }
        output = io.StringIO()
        with patch("ironshield.cli.endpoint_status", return_value=status), patch(
            "ironshield.cli.prune_old_logs",
            return_value=0,
        ), patch("ironshield.cli.log_operation"), redirect_stdout(output):
            result = main(["health", "--json"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["schema"], "ironshield.endpoint-status.v1")


if __name__ == "__main__":
    unittest.main()
