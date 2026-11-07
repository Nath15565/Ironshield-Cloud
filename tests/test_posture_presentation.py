from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from ironshield.posture.presentation import (
    PostureChangeFilter,
    PostureTimeRange,
    change_row,
    filter_changes,
    format_change_detail,
    posture_tone,
)


def _change(identifier: str, timestamp: datetime, severity: str = "High", **values: object) -> dict[str, object]:
    return {
        "change_id": identifier,
        "detected_at": timestamp.isoformat(),
        "component": values.pop("component", "Platform Security"),
        "setting_id": values.pop("setting_id", "memory_integrity"),
        "severity": severity,
        "direction": values.pop("direction", "Degradation"),
        "old_value": values.pop("old_value", True),
        "new_value": values.pop("new_value", False),
        "explanation": values.pop("explanation", "Kernel memory protections have been reduced."),
        **values,
    }


class PosturePresentationTests(unittest.TestCase):
    def test_time_and_critical_filters_compose_and_sort_newest_first(self) -> None:
        now = datetime(2026, 7, 19, 20, 0, tzinfo=timezone.utc)
        changes = [
            _change("medium", now - timedelta(hours=2), "Medium"),
            _change("old-critical", now - timedelta(days=2), "Critical"),
            _change("new-critical", now - timedelta(hours=1), "Critical"),
        ]

        filtered = filter_changes(
            changes,
            PostureChangeFilter(PostureTimeRange.LAST_24_HOURS, critical_only=True),
            now=now,
        )

        self.assertEqual([change["change_id"] for change in filtered], ["new-critical"])

    def test_today_uses_local_calendar_boundary_not_rolling_day(self) -> None:
        local_zone = timezone(timedelta(hours=-7))
        now = datetime(2026, 7, 19, 8, 0, tzinfo=timezone.utc)  # 01:00 local
        prior_local_day = _change("prior", datetime(2026, 7, 19, 6, 30, tzinfo=timezone.utc))
        current_local_day = _change("current", datetime(2026, 7, 19, 7, 30, tzinfo=timezone.utc))

        filtered = filter_changes(
            [prior_local_day, current_local_day],
            PostureChangeFilter(PostureTimeRange.TODAY),
            now=now,
            local_timezone=local_zone,
        )

        self.assertEqual([change["change_id"] for change in filtered], ["current"])

    def test_detail_includes_forensic_fields_and_renders_boolean_state(self) -> None:
        change = _change(
            "change-1",
            datetime(2026, 7, 19, 20, 0, tzinfo=timezone.utc),
            source="Registry read",
            recommended_action="Confirm whether this was an approved policy change.",
        )
        audit = {"audit_id": "audit-1", "previous_snapshot_id": "before", "snapshot_id": "after"}

        detail = format_change_detail(change, audit)
        row = change_row(change)

        self.assertIn("Audit ID: audit-1", detail)
        self.assertIn("Enabled", detail)
        self.assertIn("Disabled", detail)
        self.assertIn("Previous snapshot: before", detail)
        self.assertIn("Current snapshot: after", detail)
        self.assertEqual(row.setting, "memory_integrity")
        self.assertEqual(posture_tone("Critical"), "critical")
        self.assertEqual(posture_tone("Improvement"), "healthy")


if __name__ == "__main__":
    unittest.main()
