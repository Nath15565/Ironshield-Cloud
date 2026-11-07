from __future__ import annotations

import unittest

from ironshield.models import ScanSummary
from ironshield.policy import PilotPolicy
from ironshield.ui_state import PRIMARY_GROUPS, VIEW_TO_GROUP, health_presentation, home_outcome


class UiStateTests(unittest.TestCase):
    def test_primary_navigation_includes_posture_and_every_view_is_mapped(self) -> None:
        self.assertEqual(list(PRIMARY_GROUPS), ["home", "scan", "review", "posture", "investigate", "reports"])
        self.assertEqual(PRIMARY_GROUPS["home"][0], "Dashboard")
        self.assertEqual(PRIMARY_GROUPS["posture"][0], "Protection")
        self.assertEqual(VIEW_TO_GROUP["quarantine"], "review")
        self.assertEqual(VIEW_TO_GROUP["posture_change"], "posture")
        self.assertEqual(VIEW_TO_GROUP["cases"], "investigate")
        self.assertEqual(VIEW_TO_GROUP["change_diary"], "investigate")
        self.assertIn(
            ("change_diary", "Change Diary"),
            PRIMARY_GROUPS["investigate"][1],
        )

    def test_managed_health_presentation_explains_ready_state(self) -> None:
        policy = PilotPolicy(policy_version="pilot-1", mode="audit", managed=True, remediation_enabled=False)
        status = {
            "healthy": True,
            "packaged": True,
            "defender": {"status": "collected", "AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMRunningMode": "Normal"},
            "package_signature": {"status": "Valid"},
            "storage": {"workspace_valid": True},
        }
        presentation = health_presentation(status, policy)
        self.assertEqual(presentation["tone"], "healthy")
        self.assertIn("Defender: On", presentation["badges"])
        self.assertIn("pilot-1", presentation["badges"])
        self.assertNotIn("Signature", presentation["badges"])

    def test_unhealthy_presentation_uses_local_review_language(self) -> None:
        policy = PilotPolicy(policy_version="local-1", mode="local", managed=False)
        status = {
            "healthy": False,
            "packaged": False,
            "defender": {"status": "unavailable"},
            "package_signature": {"status": "unavailable"},
            "storage": {"workspace_valid": False},
            "errors": ["Local storage could not be verified."],
        }
        presentation = health_presentation(status, policy)
        self.assertEqual(presentation["title"], "Protection check needs review")
        self.assertNotIn("IT", presentation["title"])
        self.assertNotIn("signature", " ".join(presentation.values()).casefold())

    def test_unsigned_package_is_not_exposed_in_ui_presentation(self) -> None:
        policy = PilotPolicy(policy_version="local-1", mode="local", managed=False)
        status = {
            "healthy": False,
            "packaged": True,
            "defender": {
                "status": "collected",
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": True,
                "AMRunningMode": "Normal",
            },
            "package_signature": {"status": "NotSigned"},
            "storage": {"workspace_valid": True},
            "errors": [
                "Packaged IronShield executable does not have a valid Authenticode signature."
            ],
        }

        presentation = health_presentation(status, policy)

        self.assertEqual(presentation["tone"], "healthy")
        visible_text = " ".join(presentation.values()).casefold()
        for marker in ("signature", "unsigned", "not signed", "authenticode"):
            self.assertNotIn(marker, visible_text)

    def test_checking_presentation_has_no_package_signing_ui(self) -> None:
        policy = PilotPolicy(policy_version="local-1", mode="local", managed=False)

        visible_text = " ".join(health_presentation(None, policy).values()).casefold()

        for marker in ("signature", "unsigned", "not signed", "authenticode", "package trust"):
            self.assertNotIn(marker, visible_text)

    def test_home_outcome_is_plain_language(self) -> None:
        summary = ScanSummary([], [], 4, 0, "start", "finish", 1.0, total_count=4)
        self.assertEqual(home_outcome(summary, 0)[0], "No urgent file findings")
        summary.findings = []
        summary.cancelled = True
        self.assertIn("cancelled", home_outcome(summary, 0)[0])


if __name__ == "__main__":
    unittest.main()
