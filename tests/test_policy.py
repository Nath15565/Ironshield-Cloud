from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.policy import POLICY_SCHEMA, PolicyError, fail_safe_policy, load_policy


class PolicyTests(unittest.TestCase):
    def test_unmanaged_default_preserves_manual_workflow(self) -> None:
        with patch("ironshield.policy.policy_path", return_value=None):
            policy = load_policy()
        self.assertEqual(policy.mode, "local")
        self.assertTrue(policy.remediation_enabled)
        self.assertFalse(policy.managed)

    def test_managed_audit_policy_blocks_mutating_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "approved"
            allowed.mkdir()
            path = root / "policy.json"
            path.write_text(json.dumps({
                "schema": POLICY_SCHEMA,
                "policy_version": "pilot-test",
                "mode": "audit",
                "remediation_enabled": False,
                "allowlist_changes_enabled": False,
                "allowed_scan_roots": [str(allowed)],
            }), encoding="utf-8")
            policy = load_policy(path)
            self.assertTrue(policy.managed)
            self.assertTrue(policy.audit_only)
            self.assertTrue(policy.permits_scan_path(allowed / "file.txt"))
            self.assertFalse(policy.permits_scan_path(root / "outside.txt"))

    def test_invalid_audit_policy_is_rejected_and_fail_safe_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps({
                "schema": POLICY_SCHEMA,
                "mode": "audit",
                "remediation_enabled": True,
            }), encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(path)
        policy = fail_safe_policy("bad policy")
        self.assertFalse(policy.remediation_enabled)
        self.assertFalse(policy.allowlist_changes_enabled)
        self.assertIn("bad policy", policy.warnings)


if __name__ == "__main__":
    unittest.main()
