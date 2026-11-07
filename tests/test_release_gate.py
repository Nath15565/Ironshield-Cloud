from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.release_gate import build_gate_steps, compile_targets


class ReleaseGateTests(unittest.TestCase):
    def test_script_alias_fixtures_add_regression_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)
            alias = root / "validation" / "script-alias"
            alias.mkdir(parents=True)
            (alias / "fixtures.json").write_text("{}", encoding="utf-8")
            (alias / "report.json").write_text("{}", encoding="utf-8")
            steps = build_gate_steps(root)
            self.assertEqual(steps[-1].name, "script_alias")
            self.assertIn("--baseline", steps[-1].args)

    def test_office_boundary_fixtures_add_regression_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)
            office = root / "validation" / "office-boundary"
            office.mkdir(parents=True)
            (office / "fixtures.json").write_text("{}", encoding="utf-8")
            (office / "report.json").write_text("{}", encoding="utf-8")
            steps = build_gate_steps(root)
            self.assertEqual(steps[-1].name, "office_boundary")
            self.assertIn("--baseline", steps[-1].args)

    def test_accuracy_fixtures_add_both_regression_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)
            (root / "scripts/evaluate_scanner.py").write_text("", encoding="utf-8")
            (root / "validation/scanner-accuracy").mkdir(parents=True)
            (root / "validation/scanner-accuracy/fixtures.json").write_text("{}", encoding="utf-8")
            steps = build_gate_steps(root)
            self.assertEqual([step.name for step in steps][-2:], ["scanner_accuracy_development", "scanner_accuracy_holdout"])
            self.assertIn("--baseline", steps[-1].args)

    def test_build_gate_steps_includes_clean_corpus_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=True)

            steps = build_gate_steps(root, python_executable="python")

            self.assertEqual([step.name for step in steps], ["py_compile", "unittest", "clean_corpus"])
            self.assertIn(str(Path("ironshield") / "cache.py"), steps[0].args)
            self.assertEqual(
                steps[2].args,
                (
                    "python",
                    str(Path("scripts") / "validate_clean_corpus.py"),
                    str(Path("validation") / "clean-corpus"),
                    "--output",
                    str(Path("validation") / "clean-corpus-report.json"),
                ),
            )

    def test_build_gate_steps_skips_clean_corpus_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)

            steps = build_gate_steps(root, python_executable="python")

            self.assertEqual([step.name for step in steps], ["py_compile", "unittest"])

    def test_build_gate_steps_includes_false_positive_manifest_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False, include_false_positive_manifest=True)

            steps = build_gate_steps(root, python_executable="python")

            self.assertEqual([step.name for step in steps], ["py_compile", "unittest", "false_positives"])
            self.assertEqual(
                steps[2].args,
                (
                    "python",
                    str(Path("scripts") / "validate_false_positives.py"),
                    str(Path("validation") / "known-clean-manifest.json"),
                    "--output",
                    str(Path("validation") / "false-positive-report.json"),
                ),
            )

    def test_compile_targets_are_deduped_and_repo_relative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)

            targets = compile_targets(root)

            self.assertIn(Path("ironshield") / "cache.py", targets)
            self.assertIn(Path("ironshield") / "posture" / "models.py", targets)
            self.assertIn(Path("scripts") / "release_gate.py", targets)
            self.assertEqual(len(targets), len({str(target).casefold() for target in targets}))

    def test_package_gate_can_require_authenticode_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_gate_fixture(root, include_clean_corpus=False)
            steps = build_gate_steps(root, python_executable="python", include_package=True, require_package_signature=True)
            self.assertEqual(steps[-1].name, "release_artifacts")
            self.assertIn("--require-signature", steps[-1].args)


def _write_gate_fixture(root: Path, include_clean_corpus: bool, include_false_positive_manifest: bool = False) -> None:
    (root / "ironshield").mkdir()
    (root / "ironshield" / "cache.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "ironshield" / "posture").mkdir()
    (root / "ironshield" / "posture" / "models.py").write_text("VALUE = 2\n", encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "release_gate.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "scripts" / "validate_clean_corpus.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "scripts" / "validate_false_positives.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "tests").mkdir()
    if include_clean_corpus:
        (root / "validation" / "clean-corpus").mkdir(parents=True)
    if include_false_positive_manifest:
        (root / "validation").mkdir(parents=True, exist_ok=True)
        (root / "validation" / "known-clean-manifest.json").write_text("{}", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
