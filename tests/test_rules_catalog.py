from __future__ import annotations

import unittest

from ironshield.models import DetectionReason
from ironshield.rules_catalog import why_this_matters


class RulesCatalogTests(unittest.TestCase):
    def test_pe_overlay_reason_has_user_facing_explanation(self) -> None:
        reason = DetectionReason("pe_overlay_data", "Large PE overlay", "PE has overlay data.", 16)

        explanation = why_this_matters(reason)

        self.assertIn("data after the mapped PE sections", explanation)
        self.assertIn("This indicator alone is not malicious", explanation)

    def test_unknown_reason_gets_safe_default_explanation(self) -> None:
        reason = DetectionReason("new_future_rule", "Future Rule", "Future detail.", 10)

        explanation = why_this_matters(reason)

        self.assertIn("contributed to the score", explanation)


if __name__ == "__main__":
    unittest.main()
