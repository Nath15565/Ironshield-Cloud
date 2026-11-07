from __future__ import annotations

import inspect
import unittest

from ironshield.posture.notifications import READ_ONLY_POSTURE_WATCH_KEYS, WindowsRegistryPostureSignal


class PostureNotificationTests(unittest.TestCase):
    def test_non_windows_signal_is_explicitly_unavailable(self) -> None:
        statuses: list[str] = []
        signal = WindowsRegistryPostureSignal(platform="posix", status_callback=statuses.append)

        started = signal.start(lambda _source: self.fail("unsupported signal invoked callback"))

        self.assertFalse(started)
        self.assertFalse(signal.running)
        self.assertTrue(any("only on Windows" in status for status in statuses))

    def test_native_watcher_is_fixed_read_only_notification_code(self) -> None:
        source = inspect.getsource(__import__("ironshield.posture.notifications", fromlist=["*"]))
        lowered = source.casefold()

        self.assertGreaterEqual(len(READ_ONLY_POSTURE_WATCH_KEYS), 3)
        self.assertIn("regnotifychangekeyvalue", lowered)
        for forbidden in ("regsetvalue", "createkey", "deletekey", "setvalueex"):
            self.assertNotIn(forbidden, lowered)


if __name__ == "__main__":
    unittest.main()
