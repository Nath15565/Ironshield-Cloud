"""Replay identity regressions against the Python code embedded in a preview.

This complements the real executable smoke test: the source Python runtime loads
IronShield modules exclusively from the executable's PYZ archive, while unittest
and its temporary, inert fixtures remain in the source tree.
"""
import importlib.abc
import importlib.util
from pathlib import Path
import sys
import unittest

from PyInstaller.archive.readers import CArchiveReader

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
bundle = Path(sys.argv[1])
archive = CArchiveReader(str(bundle)).open_embedded_archive("PYZ.pyz")
loaded = set()


class BundleModules(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path=None, target=None):
        if fullname != "ironshield" and not fullname.startswith("ironshield."):
            return None
        if fullname not in archive.toc:
            raise ImportError(f"Required module absent from packaged archive: {fullname}")
        return importlib.util.spec_from_loader(fullname, self, is_package=archive.toc[fullname][0] == 1)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        code = archive.extract(module.__name__)
        module.__file__ = code.co_filename
        loaded.add(module.__name__)
        exec(code, module.__dict__)


sys.meta_path.insert(0, BundleModules())
test_modules = ["tests.test_correlation_search", "tests.test_evidence_timeline"]
# The CLI does not expose live process/behavior collection, so PyInstaller omits
# those adapters. Its bundle still carries workspace/evidence/correlation code.
if "ironshield.audits" in archive.toc:
    test_modules.append("tests.test_evidence_identity")
suite = unittest.defaultTestLoader.loadTestsFromNames(test_modules)
result = unittest.TextTestRunner(verbosity=1).run(suite)
assert {"ironshield.identity", "ironshield.correlation", "ironshield.evidence", "ironshield.workspace"} <= loaded
print(f"Loaded {len(loaded)} IronShield modules from {bundle.name}; ran {result.testsRun} tests.")
raise SystemExit(0 if result.wasSuccessful() else 1)
