from __future__ import annotations

import base64
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ironshield.signature import SignatureChecker


class SignatureTests(unittest.TestCase):
    def test_quoted_path_is_data_and_powershell_module_environment_is_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a 'quoted'; name.exe"
            path.write_bytes(b"inert")
            completed = subprocess.CompletedProcess([], 0, '{"Status":"Valid","Signer":"Test"}', '')
            with patch("ironshield.signature.subprocess.run", return_value=completed) as run:
                info = SignatureChecker().check(path)
            args = run.call_args.args[0]
            self.assertEqual(args[-2], "-EncodedCommand")
            script = base64.b64decode(args[-1]).decode("utf-16le")
            self.assertIn("-LiteralPath '" + str(path.resolve()).replace("'", "''") + "'", script)
            self.assertNotIn("$args[0]", script)
            self.assertTrue(run.call_args.kwargs["env"]["PSModulePath"].endswith(r"WindowsPowerShell\v1.0\Modules"))
            self.assertNotEqual(args[0], "powershell")
            self.assertTrue(info.signed)

    def test_unknown_signature_result_remains_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.exe"
            path.write_bytes(b"inert")
            with patch("ironshield.signature.subprocess.run", return_value=subprocess.CompletedProcess([], 0, '{"Status":"UnknownError"}', '')):
                self.assertIsNone(SignatureChecker().check(path).signed)

    def test_changed_file_does_not_reuse_signature_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.exe"
            path.write_bytes(b"one")
            checker = SignatureChecker()
            completed = subprocess.CompletedProcess([], 0, '{"Status":"NotSigned"}', '')
            with patch("ironshield.signature.subprocess.run", return_value=completed) as run:
                checker.check(path)
                checker.check(path)
                path.write_bytes(b"different size")
                checker.check(path)
            self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
