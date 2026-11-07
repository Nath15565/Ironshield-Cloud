from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from ironshield.cli import main
from ironshield.posture.models import MachineContext, PostureCollectionResult, PostureSnapshot


class PostureCliTests(unittest.TestCase):
    def test_empty_history_reports_valid_genesis_chain(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir, patch.dict(os.environ, {"IRONSHIELD_HOME": temp_dir}, clear=False):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["posture", "history", "--json"])
            payload = json.loads(output.getvalue())

        self.assertEqual(result, 0)
        self.assertEqual(payload["schema"], "ironshield.posture.history.v1")
        self.assertTrue(payload["audit_integrity"]["valid"])
        self.assertEqual(payload["audit_integrity"]["record_count"], 0)
        self.assertTrue(payload["snapshot_integrity"]["valid"])
        self.assertEqual(payload["snapshot_integrity"]["record_count"], 0)
        self.assertEqual(payload["snapshots"], [])

    def test_cancelled_partial_collection_has_explicit_json_and_nonzero_exit(self) -> None:
        machine = MachineContext("HOST", "a" * 64, "AMD64", "Windows 11", "10.0", "26100", "boot")
        snapshot = PostureSnapshot.create(
            machine,
            [],
            [],
            0,
            0,
            0,
            119,
            complete=False,
            cancelled=True,
            collected_at="2026-07-19T20:00:00+00:00",
        )
        result_value = PostureCollectionResult(
            snapshot,
            collection_warnings=("Collection cancelled.",),
            complete=False,
            cancelled=True,
        )
        with tempfile.TemporaryDirectory() as temp_dir, patch.dict(
            os.environ,
            {"IRONSHIELD_HOME": temp_dir},
            clear=False,
        ), patch("ironshield.posture.service.PostureService.collect", return_value=result_value):
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["posture", "collect", "--json", "--timeout", "1"])
            payload = json.loads(output.getvalue())

        self.assertEqual(result, 9)
        self.assertFalse(payload["complete"])
        self.assertTrue(payload["cancelled"])


if __name__ == "__main__":
    unittest.main()
