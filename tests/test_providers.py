from __future__ import annotations

import unittest

from ironshield.providers import (
    ProviderStatus,
    provider_collected,
    provider_permission_limited,
    provider_statuses_from_mapping,
    provider_unsupported,
)


class ProviderStatusTests(unittest.TestCase):
    def test_provider_status_round_trip_accepts_provider_alias(self) -> None:
        status = ProviderStatus.from_dict(
            {
                "provider": "event-log",
                "status": "Unsupported",
                "severity": "warning",
                "detail": "Windows event logs are not available on this platform.",
                "guidance": "No action required.",
                "metadata": {"platform": "linux"},
            }
        )
        payload = status.to_dict()
        reloaded = ProviderStatus.from_dict(payload)

        self.assertEqual(status.provider, "event-log")
        self.assertEqual(payload["name"], "event-log")
        self.assertEqual(payload["provider"], "event-log")
        self.assertEqual(reloaded.guidance, "No action required.")
        self.assertEqual(reloaded.metadata["platform"], "linux")

    def test_provider_helpers_use_neutral_limited_statuses(self) -> None:
        collected = provider_collected("network")
        unsupported = provider_unsupported("event-log", "Provider not present")
        limited = provider_permission_limited("processes", "Some process paths were not collected")

        self.assertEqual(collected.severity, "success")
        self.assertEqual(unsupported.severity, "warning")
        self.assertEqual(limited.status, "Permission limited")

    def test_provider_statuses_from_mapping_marks_coverage_context(self) -> None:
        statuses = provider_statuses_from_mapping(
            {
                "event-log": "unsupported on this platform",
                "network": "current snapshot collected",
                "sysmon": "no matching events",
            }
        )

        by_name = {status.name: status for status in statuses}
        self.assertEqual(by_name["event-log"].status, "Limited")
        self.assertEqual(by_name["event-log"].severity, "warning")
        self.assertEqual(by_name["sysmon"].status, "No data")
        self.assertEqual(by_name["network"].severity, "info")


if __name__ == "__main__":
    unittest.main()
