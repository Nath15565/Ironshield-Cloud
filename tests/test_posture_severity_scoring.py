from __future__ import annotations

import unittest

from ironshield.posture.models import ChangeDirection, ChangeType, PostureSeverity, PostureSetting, SettingState
from ironshield.posture.scoring import CONTROL_WEIGHTS, calculate_posture_score
from ironshield.posture.severity import classify_change


class PostureSeverityAndScoringTests(unittest.TestCase):
    def test_required_protection_loss_rules(self) -> None:
        secure_boot = classify_change("device.secure_boot", SettingState.ENABLED, SettingState.DISABLED, ChangeType.MODIFIED, True, False)
        memory = classify_change("device.memory_integrity", SettingState.ENABLED, SettingState.DISABLED, ChangeType.MODIFIED, True, False)
        firewall = classify_change("firewall.public", SettingState.ENABLED, SettingState.DISABLED, ChangeType.MODIFIED, True, False)
        self.assertEqual(secure_boot.severity, PostureSeverity.CRITICAL)
        self.assertEqual(memory.severity, PostureSeverity.HIGH)
        self.assertEqual(firewall.severity, PostureSeverity.HIGH)

        for setting_id in (
            "defender.real_time_protection",
            "defender.cloud_protection",
            "defender.behavior_monitoring",
            "defender.tamper_protection",
            "device.lsa_protection",
            "device.vulnerable_driver_blocklist",
            "firewall.domain",
            "firewall.private",
            "firewall.public",
            "system.smartscreen",
        ):
            with self.subTest(setting_id=setting_id):
                decision = classify_change(
                    setting_id,
                    SettingState.ENABLED,
                    SettingState.DISABLED,
                    ChangeType.MODIFIED,
                    True,
                    False,
                )
                self.assertEqual(decision.severity, PostureSeverity.HIGH)
                self.assertEqual(decision.direction, ChangeDirection.DEGRADATION)

    def test_improvement_fast_startup_and_unknown_are_not_regressions(self) -> None:
        improvement = classify_change("device.memory_integrity", SettingState.DISABLED, SettingState.ENABLED, ChangeType.MODIFIED, False, True)
        fast_startup = classify_change("system.fast_startup", SettingState.ENABLED, SettingState.DISABLED, ChangeType.MODIFIED, True, False)
        unknown = classify_change("device.memory_integrity", SettingState.ENABLED, SettingState.UNKNOWN, ChangeType.UNKNOWN, True, None)
        not_applicable = classify_change(
            "device.memory_integrity",
            SettingState.ENABLED,
            SettingState.NOT_APPLICABLE,
            ChangeType.MODIFIED,
            True,
            None,
        )
        self.assertEqual(improvement.direction, ChangeDirection.IMPROVEMENT)
        self.assertEqual(fast_startup.severity, PostureSeverity.INFORMATIONAL)
        self.assertEqual(fast_startup.direction, ChangeDirection.NEUTRAL)
        self.assertEqual(unknown.direction, ChangeDirection.COVERAGE)
        self.assertEqual(unknown.severity, PostureSeverity.INFORMATIONAL)
        self.assertEqual(not_applicable.direction, ChangeDirection.COVERAGE)

    def test_score_reports_coverage_separately(self) -> None:
        settings = [
            PostureSetting.create("device.secure_boot", "Device", "Secure Boot", SettingState.ENABLED, True, "fixture"),
            PostureSetting.create("device.memory_integrity", "Device", "Memory Integrity", SettingState.DISABLED, False, "fixture"),
            PostureSetting.create("firewall.public", "Firewall", "Public Firewall", SettingState.UNKNOWN, None, "fixture"),
        ]
        result = calculate_posture_score(settings)
        self.assertLess(result.score, 100)
        self.assertLess(result.coverage_percent, 100)
        self.assertEqual([item.setting_id for item in result.deductions], ["device.memory_integrity"])

    def test_missing_expected_controls_reduce_coverage_denominator(self) -> None:
        secure_boot = PostureSetting.create(
            "device.secure_boot",
            "Device",
            "Secure Boot",
            SettingState.ENABLED,
            True,
            "fixture",
        )

        result = calculate_posture_score([secure_boot])

        self.assertEqual(result.score, 100)
        self.assertEqual(result.known_weight, CONTROL_WEIGHTS["device.secure_boot"])
        self.assertEqual(result.applicable_weight, sum(CONTROL_WEIGHTS.values()))
        self.assertEqual(
            result.coverage_percent,
            round(CONTROL_WEIGHTS["device.secure_boot"] / sum(CONTROL_WEIGHTS.values()) * 100, 2),
        )

    def test_vbs_score_requires_structured_running_runtime_and_handles_legacy_boolean(self) -> None:
        running = PostureSetting.create(
            "device.virtualization_based_security",
            "Device",
            "Virtualization Based Security",
            SettingState.ENABLED,
            {"configured": True, "running": True, "runtime_status": 2},
            "fixture",
        )
        not_running = PostureSetting.create(
            "device.virtualization_based_security",
            "Device",
            "Virtualization Based Security",
            SettingState.CONFIGURED,
            {"configured": True, "running": False, "runtime_status": 1},
            "fixture",
        )
        configured_only = PostureSetting.create(
            "device.virtualization_based_security",
            "Device",
            "Virtualization Based Security",
            SettingState.CONFIGURED,
            {"configured": True, "running": None, "runtime_status": None},
            "fixture",
        )
        legacy = PostureSetting.create(
            "device.virtualization_based_security",
            "Device",
            "Virtualization Based Security",
            SettingState.ENABLED,
            True,
            "fixture",
        )

        self.assertEqual(calculate_posture_score([running]).score, 100)
        legacy_result = calculate_posture_score([legacy])
        self.assertEqual(legacy_result.known_weight, 0)
        self.assertEqual(legacy_result.coverage_percent, 0)
        degraded = calculate_posture_score([not_running])
        self.assertEqual(degraded.score, 0)
        self.assertEqual([item.setting_id for item in degraded.deductions], ["device.virtualization_based_security"])
        coverage_only = calculate_posture_score([configured_only])
        self.assertEqual(coverage_only.known_weight, 0)
        self.assertEqual(coverage_only.coverage_percent, 0)

    def test_hvci_and_lsa_require_runtime_proof_for_healthy_score(self) -> None:
        configured_hvci = PostureSetting.create(
            "device.memory_integrity",
            "Device",
            "Memory Integrity",
            SettingState.CONFIGURED,
            {"configured": True, "running": None},
            "registry fixture",
        )
        configured_lsa = PostureSetting.create(
            "device.lsa_protection",
            "Device",
            "LSA Protection",
            SettingState.CONFIGURED,
            {"configured": True, "running": None, "registry_mode": 2},
            "registry fixture",
        )

        result = calculate_posture_score([configured_hvci, configured_lsa])

        self.assertEqual(result.known_weight, 0)
        self.assertEqual(result.coverage_percent, 0)
        self.assertEqual(result.deductions, ())

        disabled = classify_change(
            "device.memory_integrity",
            SettingState.CONFIGURED,
            SettingState.DISABLED,
            ChangeType.MODIFIED,
            {"configured": True, "running": True},
            {"configured": False, "running": None},
        )
        self.assertEqual(disabled.severity, PostureSeverity.HIGH)
        self.assertEqual(disabled.direction, ChangeDirection.DEGRADATION)

    def test_exploit_protection_all_off_is_not_scored_healthy_and_weakening_is_high(self) -> None:
        all_off_value = {"DEP": {"Enable": "OFF"}, "ASLR": {"BottomUp": "OFF"}}
        all_off = PostureSetting.create(
            "system.exploit_protection",
            "Windows Exploit Protection",
            "System mitigations",
            SettingState.CONFIGURED,
            all_off_value,
            "fixture",
        )

        score = calculate_posture_score([all_off])
        weakened = classify_change(
            "system.exploit_protection",
            SettingState.CONFIGURED,
            SettingState.CONFIGURED,
            ChangeType.MODIFIED,
            {"DEP": {"Enable": "ON"}, "ASLR": {"BottomUp": "ON"}},
            all_off_value,
        )

        self.assertNotIn("system.exploit_protection", CONTROL_WEIGHTS)
        self.assertEqual(score.known_weight, 0)
        self.assertEqual(score.deductions, ())
        self.assertEqual(weakened.severity, PostureSeverity.HIGH)
        self.assertEqual(weakened.direction, ChangeDirection.DEGRADATION)

        inverse_field = classify_change(
            "system.exploit_protection",
            SettingState.CONFIGURED,
            SettingState.CONFIGURED,
            ChangeType.MODIFIED,
            {"BinarySignature": {"AllowStoreSignedBinaries": 2}},
            {"BinarySignature": {"AllowStoreSignedBinaries": 1}},
        )
        self.assertEqual(inverse_field.severity, PostureSeverity.MEDIUM)
        self.assertEqual(inverse_field.direction, ChangeDirection.NEUTRAL)


if __name__ == "__main__":
    unittest.main()
