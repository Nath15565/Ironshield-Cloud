from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ironshield.safe_io import safe_write_text


class SafeIoTests(unittest.TestCase):
    def test_safe_write_text_creates_parent_and_replaces_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "cache.json"

            returned = safe_write_text(target, "{\"ok\": true}")
            safe_write_text(target, "{\"ok\": false}")

            self.assertEqual(returned, target)
            self.assertEqual(target.read_text(encoding="utf-8"), "{\"ok\": false}")
            self.assertEqual(list(target.parent.glob("*.tmp")), [])

    def test_safe_write_text_keeps_existing_file_when_replace_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            target.write_text("old", encoding="utf-8")

            with mock.patch("ironshield.safe_io.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    safe_write_text(target, "new")

            self.assertEqual(target.read_text(encoding="utf-8"), "old")
            self.assertEqual(list(target.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
