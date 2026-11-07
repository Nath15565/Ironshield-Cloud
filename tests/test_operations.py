from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ironshield.operations import endpoint_status, export_support_bundle, redact_sensitive
from ironshield.policy import PilotPolicy


class OperationsTests(unittest.TestCase):
    def test_managed_health_fails_closed_when_defender_cannot_be_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("ironshield.operations.app_data_dir", return_value=Path(tmp)), patch(
            "ironshield.operations.defender_status", return_value={"status": "unavailable"}
        ), patch("ironshield.operations.executable_signature_status", return_value={"status": "not-packaged"}):
            status = endpoint_status(PilotPolicy(managed=True, mode="audit", remediation_enabled=False))
        self.assertFalse(status["healthy"])
        self.assertTrue(any("Defender" in error for error in status["errors"]))

    def test_sensitive_values_are_redacted_recursively(self) -> None:
        value = {
            "token": "abc",
            "nested": {"message": "password=hunter2 keep=true"},
            "items": ["Authorization: bearer-value"],
        }
        redacted = redact_sensitive(value)
        self.assertEqual(redacted["token"], "[REDACTED]")
        self.assertNotIn("hunter2", redacted["nested"]["message"])
        self.assertNotIn("bearer-value", redacted["items"][0])

    def test_support_bundle_excludes_workspace_and_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            destination = root / "reports" / "support.zip"
            with patch("ironshield.operations.app_data_dir", return_value=root), patch(
                "ironshield.operations.defender_status", return_value={"status": "test"}
            ), patch("ironshield.operations.executable_signature_status", return_value={"status": "test"}):
                export_support_bundle(destination, PilotPolicy())
            with zipfile.ZipFile(destination) as bundle:
                names = set(bundle.namelist())
                manifest = json.loads(bundle.read("manifest.json"))
            self.assertIn("endpoint-status.json", names)
            self.assertNotIn("workspace.json", names)
            self.assertIn("workspace evidence", manifest["excludes"])


if __name__ == "__main__":
    unittest.main()
