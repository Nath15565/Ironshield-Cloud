from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from ironshield.evidence import CollectionRun, EvidenceItem
from ironshield.health.engine import (
    DOMAIN_WEIGHTS,
    SIGNAL_WEIGHTS,
    HealthEngine,
    calculate_broad_scan_freshness,
)
from ironshield.health.models import HealthAssessment
from ironshield.posture.models import (
    MachineContext,
    PostureSetting,
    PostureSnapshot,
    SettingState,
)
from ironshield.workspace import TriageRecord


NOW = datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)


class _Workspace:
    def __init__(self) -> None:
        self.runs: dict[str, CollectionRun] = {}
        self.triage: dict[str, TriageRecord] = {}
        self.evidence: dict[str, EvidenceItem] = {}

    def triage_display_status(self, record: TriageRecord) -> str:
        return record.status


def _setting(
    setting_id: str,
    value,
    *,
    state: SettingState | None = None,
    source_status: str = "Collected",
    applicable: bool = True,
) -> PostureSetting:
    if state is None:
        state = SettingState.ENABLED if value is True else SettingState.DISABLED if value is False else SettingState.CONFIGURED
    return PostureSetting.create(
        setting_id,
        "Fixture",
        setting_id,
        state,
        value,
        f"fixture:{setting_id}",
        applicable=applicable,
        metadata={"source_status": source_status},
    )


def _healthy_settings() -> dict[str, PostureSetting]:
    values = {
        "defender.antivirus_enabled": True,
        "defender.real_time_protection": True,
        "defender.cloud_protection": True,
        "defender.behavior_monitoring": True,
        "defender.tamper_protection": True,
        "defender.controlled_folder_access": {"mode": "Enabled", "raw_value": 1},
        "firewall.domain": True,
        "firewall.private": True,
        "firewall.public": True,
        "system.smartscreen": True,
        "device.memory_integrity": {"configured": True, "running": True},
        "device.lsa_protection": {"configured": True, "running": True},
        "device.virtualization_based_security": {"configured": True, "running": True},
        "device.secure_boot": True,
        "device.vulnerable_driver_blocklist": True,
        "device.os_volume_encryption": {
            "protection_status": "On",
            "volume_status": "FullyEncrypted",
            "encryption_percentage": 100,
        },
        "system.uac": True,
        "maintenance.windows_update": {
            "pending_count": 0,
            "last_successful_update": "2026-07-20T00:00:00Z",
        },
        "maintenance.pending_restart": False,
        "defender.security_intelligence": {
            "version": "1.2.345.0",
            "age_days": 0,
            "updated_at": "2026-07-28T10:00:00Z",
        },
        "defender.scan_history": {"QuickScanAge": 1},
        "security_center.antivirus_providers": [
            {"display_name": "Fixture Defender", "active": True}
        ],
    }
    settings = {key: _setting(key, value) for key, value in values.items()}
    settings["maintenance.pending_restart"] = _setting(
        "maintenance.pending_restart",
        False,
        state=SettingState.DISABLED,
    )
    return settings


def _snapshot(
    overrides: dict[str, PostureSetting] | None = None,
    *,
    collected_at: datetime = NOW,
) -> PostureSnapshot:
    settings = _healthy_settings()
    settings.update(overrides or {})
    machine = MachineContext(
        "LAB-ENDPOINT",
        "a" * 64,
        "64-bit",
        "Windows 11 Pro",
        "10.0.26100",
        "26100",
        "b" * 64,
        "2026-07-28T10:00:00Z",
    )
    return PostureSnapshot.create(
        machine,
        settings.values(),
        (),
        100,
        100,
        100,
        100,
        collected_at=collected_at.isoformat(),
    )


def _workspace_with_scan(
    *,
    scope: str = "folder",
    age_days: int = 0,
    status: str = "Completed",
) -> _Workspace:
    workspace = _Workspace()
    finished = NOW - timedelta(days=age_days)
    run = CollectionRun(
        id=f"run-{scope}-{age_days}",
        kind="scan",
        status=status,
        started_at=finished.isoformat(),
        finished_at=finished.isoformat(),
        metadata={"scan_scope": scope},
    )
    workspace.runs[run.id] = run
    return workspace


def _add_triage(
    workspace: _Workspace,
    *,
    record_id: str,
    status: str,
    severity: str,
    age_days: int,
    evidence_id: str | None = None,
) -> None:
    evidence_key = evidence_id or f"evidence-{record_id}"
    observed = NOW - timedelta(days=age_days)
    workspace.evidence[evidence_key] = EvidenceItem(
        id=evidence_key,
        type="Fixture",
        source_run_id=None,
        title=f"Fixture {record_id}",
        subject=f"fixture-{record_id}",
        normalized_subject=f"fixture-{record_id}",
        risk_level=severity,
        observed_at=observed.isoformat(),
    )
    workspace.triage[record_id] = TriageRecord(
        id=record_id,
        kind="Fixture",
        title=f"Fixture {record_id}",
        subject=f"fixture-{record_id}",
        risk_score={"Critical": 90, "High": 70, "Medium": 40, "Low": 10}[severity],
        risk_level=severity,
        status=status,
        evidence_ids=[evidence_key],
        created_at=observed.isoformat(),
        updated_at=observed.isoformat(),
    )


class HealthEngineTests(unittest.TestCase):
    def test_all_domain_and_signal_weights_are_explicit_and_balanced(self) -> None:
        self.assertEqual(sum(DOMAIN_WEIGHTS.values()), 100)
        self.assertEqual(
            DOMAIN_WEIGHTS,
            {
                "protection_configuration": 40.0,
                "device_security": 20.0,
                "security_maintenance": 15.0,
                "threat_activity": 25.0,
            },
        )
        for domain_id, weights in SIGNAL_WEIGHTS.items():
            with self.subTest(domain=domain_id):
                self.assertEqual(sum(weights.values()), 100)

    def test_fully_known_healthy_state_scores_100_with_high_confidence(self) -> None:
        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW,
        )
        self.assertEqual(assessment.overall_score, 100)
        self.assertEqual(assessment.confidence_percent, 100)
        self.assertEqual(assessment.confidence_level, "High")
        self.assertEqual(
            [domain.score for domain in assessment.domains],
            [100, 100, 100, 100],
        )

    def test_unknown_signal_is_excluded_from_score_and_lowers_confidence(self) -> None:
        unknown = _setting(
            "defender.cloud_protection",
            None,
            state=SettingState.UNAVAILABLE,
            source_status="Permission limited",
        )
        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot({"defender.cloud_protection": unknown}),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW,
        )
        signal = next(
            item
            for item in assessment.signals
            if item.signal_id == "defender.cloud_protection"
        )
        self.assertFalse(signal.known)
        self.assertEqual(signal.state, "Permission limited")
        self.assertEqual(assessment.overall_score, 100)
        self.assertLess(assessment.confidence_percent, 100)
        self.assertNotIn(39, assessment.applied_safety_caps)

    def test_existing_collector_values_feed_their_health_signals(self) -> None:
        cases = (
            (
                "defender.controlled_folder_access",
                _setting(
                    "defender.controlled_folder_access",
                    {"mode": "Audit", "raw_value": 2},
                ),
                5.0,
                "Partial",
            ),
            (
                "device.os_volume_encryption",
                _setting(
                    "device.os_volume_encryption",
                    {
                        "protection_status": "On",
                        "volume_status": "EncryptionInProgress",
                        "encryption_percentage": 50,
                    },
                ),
                10.0,
                "Partial",
            ),
            (
                "maintenance.windows_update",
                _setting(
                    "maintenance.windows_update",
                    {"pending_count": 6},
                ),
                10.0,
                "Partial",
            ),
            (
                "maintenance.pending_restart",
                _setting("maintenance.pending_restart", True),
                0.0,
                "Attention",
            ),
            (
                "defender.security_intelligence",
                _setting(
                    "defender.security_intelligence",
                    {"version": "1.2.345.0", "age_days": 4},
                ),
                10.0,
                "Partial",
            ),
            (
                "defender.scan_history",
                _setting("defender.scan_history", {"QuickScanAge": 10}),
                11.25,
                "Partial",
            ),
            (
                "system.uac",
                _setting("system.uac", False),
                0.0,
                "Attention",
            ),
        )
        for signal_id, override, contribution, state in cases:
            with self.subTest(signal_id=signal_id):
                assessment = HealthEngine().assess(
                    posture_snapshot=_snapshot({signal_id: override}),
                    endpoint_readiness=None,
                    workspace=_workspace_with_scan(),
                    now=NOW,
                )
                signal = next(
                    item
                    for item in assessment.signals
                    if item.signal_id == signal_id
                )
                self.assertTrue(signal.known)
                self.assertEqual(signal.score_contribution, contribution)
                self.assertEqual(signal.state, state)

    def test_collector_failure_states_remain_explicit_coverage_gaps(self) -> None:
        for source_status, expected_state in (
            ("Timeout", "Timed out"),
            ("Malformed", "Malformed"),
            ("Unavailable", "Unavailable"),
            ("Cancelled", "Cancelled"),
        ):
            with self.subTest(source_status=source_status):
                unavailable = _setting(
                    "maintenance.windows_update",
                    None,
                    state=SettingState.UNAVAILABLE,
                    source_status=source_status,
                )
                assessment = HealthEngine().assess(
                    posture_snapshot=_snapshot(
                        {"maintenance.windows_update": unavailable}
                    ),
                    endpoint_readiness=None,
                    workspace=_workspace_with_scan(),
                    now=NOW,
                )
                signal = next(
                    item
                    for item in assessment.signals
                    if item.signal_id == "maintenance.windows_update"
                )
                self.assertFalse(signal.known)
                self.assertEqual(signal.state, expected_state)
                self.assertLess(assessment.confidence_percent, 100)

    def test_clean_recent_scan_cannot_hide_disabled_defender(self) -> None:
        disabled = _setting("defender.antivirus_enabled", False)
        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot(
                {"defender.antivirus_enabled": disabled}
            ),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW,
        )
        self.assertLessEqual(assessment.overall_score, 39)
        self.assertIn(39, assessment.applied_safety_caps)
        self.assertGreater(assessment.uncapped_score, assessment.overall_score)

    def test_each_disclosed_safety_cap_is_applied(self) -> None:
        cases = (
            (
                {
                    "security_center.antivirus_providers": _setting(
                        "security_center.antivirus_providers",
                        [],
                        state=SettingState.NOT_CONFIGURED,
                    )
                },
                29,
                None,
            ),
            (
                {"device.secure_boot": _setting("device.secure_boot", False)},
                69,
                None,
            ),
            (
                {"firewall.public": _setting("firewall.public", False)},
                69,
                None,
            ),
        )
        for overrides, expected_cap, _ in cases:
            with self.subTest(cap=expected_cap, setting=next(iter(overrides))):
                assessment = HealthEngine().assess(
                    posture_snapshot=_snapshot(overrides),
                    endpoint_readiness=None,
                    workspace=_workspace_with_scan(),
                    now=NOW,
                )
                self.assertIn(expected_cap, assessment.applied_safety_caps)
                self.assertLessEqual(assessment.overall_score, expected_cap)

        critical_workspace = _workspace_with_scan()
        _add_triage(
            critical_workspace,
            record_id="critical",
            status="New",
            severity="Critical",
            age_days=1,
        )
        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=critical_workspace,
            now=NOW,
        )
        self.assertIn(49, assessment.applied_safety_caps)
        self.assertLessEqual(assessment.overall_score, 49)

    def test_threat_status_filter_points_expiry_and_deduplication(self) -> None:
        workspace = _workspace_with_scan()
        unresolved = (
            ("critical", "New", "Critical", 1),
            ("high", "Reviewing", "High", 2),
            ("medium", "Suspicious", "Medium", 3),
            ("low", "Needs Expert Review", "Low", 4),
            ("follow", "Needs Follow-up", "Low", 30),
        )
        for record_id, status, severity, age in unresolved:
            _add_triage(
                workspace,
                record_id=record_id,
                status=status,
                severity=severity,
                age_days=age,
            )
        _add_triage(
            workspace,
            record_id="resolved",
            status="Benign",
            severity="Critical",
            age_days=1,
        )
        _add_triage(
            workspace,
            record_id="expired",
            status="New",
            severity="Critical",
            age_days=31,
        )
        _add_triage(
            workspace,
            record_id="duplicate",
            status="New",
            severity="Low",
            age_days=1,
            evidence_id="evidence-high",
        )

        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=workspace,
            now=NOW,
        )
        threat = next(
            domain
            for domain in assessment.domains
            if domain.domain_id == "threat_activity"
        )
        self.assertEqual(threat.score, 28)
        self.assertEqual(len(threat.deductions), 5)
        self.assertEqual(
            sum(item.points for item in threat.deductions),
            72,
        )

    def test_scan_freshness_boundaries_and_scope_filtering(self) -> None:
        expected = {
            0: 100,
            7: 100,
            8: 75,
            14: 75,
            15: 40,
            30: 40,
            31: 0,
        }
        for age, score in expected.items():
            with self.subTest(age=age):
                workspace = _workspace_with_scan(age_days=age)
                actual, _, _ = calculate_broad_scan_freshness(
                    workspace.runs.values(),
                    now=NOW,
                )
                self.assertEqual(actual, score)
        for scope in ("file", "watcher", ""):
            with self.subTest(scope=scope):
                workspace = _workspace_with_scan(scope=scope)
                actual, finished_at, _ = calculate_broad_scan_freshness(
                    workspace.runs.values(),
                    now=NOW,
                )
                self.assertEqual(actual, 0)
                self.assertIsNone(finished_at)
        cancelled = _workspace_with_scan(status="Cancelled")
        self.assertEqual(
            calculate_broad_scan_freshness(
                cancelled.runs.values(),
                now=NOW,
            )[0],
            0,
        )

    def test_stale_posture_is_a_confidence_gap_not_a_disabled_control(self) -> None:
        assessment = HealthEngine().assess(
            posture_snapshot=_snapshot(
                collected_at=NOW - timedelta(minutes=31)
            ),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW,
        )
        secure_boot = next(
            item
            for item in assessment.signals
            if item.signal_id == "device.secure_boot"
        )
        self.assertEqual(secure_boot.state, "Stale")
        self.assertFalse(secure_boot.known)
        self.assertNotIn(69, assessment.applied_safety_caps)
        self.assertEqual(assessment.confidence_level, "Low")

    def test_no_known_signals_uses_not_enough_data_instead_of_zero(self) -> None:
        assessment = HealthEngine().assess(
            posture_snapshot=None,
            endpoint_readiness=None,
            workspace=None,
            now=NOW,
        )
        self.assertIsNone(assessment.overall_score)
        self.assertEqual(assessment.health_label, "Not enough data")
        self.assertEqual(assessment.confidence_level, "Not enough data")

    def test_schema_round_trip_and_trend_direction(self) -> None:
        first = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(age_days=31),
            now=NOW,
        )
        second = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(age_days=0),
            now=NOW + timedelta(minutes=1),
            previous=first,
        )
        self.assertEqual(HealthAssessment.from_dict(second.to_dict()), second)
        self.assertEqual(second.trend_direction, "Improving")

    def test_reobserved_unresolved_evidence_changes_source_state_hash(self) -> None:
        workspace = _workspace_with_scan()
        _add_triage(
            workspace,
            record_id="reobserved",
            status="Reviewing",
            severity="High",
            age_days=29,
        )
        first = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=workspace,
            now=NOW,
        )
        new_evidence = EvidenceItem(
            id="evidence-reobserved-new",
            type="Fixture",
            source_run_id=None,
            title="Reobserved fixture",
            subject="fixture-reobserved",
            normalized_subject="fixture-reobserved",
            risk_level="High",
            observed_at=NOW.isoformat(),
        )
        workspace.evidence[new_evidence.id] = new_evidence
        workspace.triage["reobserved"].evidence_ids.append(new_evidence.id)

        second = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=workspace,
            now=NOW + timedelta(minutes=1),
            previous=first,
        )

        self.assertEqual(first.overall_score, second.overall_score)
        self.assertNotEqual(first.source_state_hash, second.source_state_hash)

    def test_new_defender_event_updates_assessment_source_without_inventing_risk(self) -> None:
        first = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW,
            defender_events=({"id": "defender-event-1"},),
        )
        second = HealthEngine().assess(
            posture_snapshot=_snapshot(),
            endpoint_readiness=None,
            workspace=_workspace_with_scan(),
            now=NOW + timedelta(minutes=1),
            previous=first,
            defender_events=(
                {"id": "defender-event-1"},
                {"id": "defender-event-2"},
            ),
        )

        self.assertEqual(first.overall_score, second.overall_score)
        self.assertNotEqual(first.source_state_hash, second.source_state_hash)


if __name__ == "__main__":
    unittest.main()
