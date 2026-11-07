from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


REPO_ROOT = Path(__file__).resolve().parents[1]
EXTRA_COMPILE_TARGETS = (
    Path("IronShield.pyw"),
    Path("run_ironshield.py"),
    Path("run_ironshield_cli.py"),
    Path("scripts") / "validate_clean_corpus.py",
    Path("scripts") / "validate_false_positives.py",
    Path("scripts") / "release_gate.py",
    Path("scripts") / "generate_release_artifacts.py",
    Path("scripts") / "generate_windows_version_info.py",
    Path("scripts") / "validate_release_artifacts.py",
    Path("scripts") / "evaluate_pilot_readiness.py",
    Path("scripts") / "evaluate_scanner.py",
    Path("scripts") / "create_evaluation_suite.py",
    Path("scripts") / "run_evaluation_suite.py",
)


@dataclass(frozen=True)
class GateStep:
    name: str
    args: tuple[str, ...]
    cwd: Path


def compile_targets(root: Path) -> list[Path]:
    root = root.resolve()
    targets: list[Path] = []
    package_dir = root / "ironshield"
    if package_dir.exists():
        targets.extend(path.relative_to(root) for path in sorted(package_dir.rglob("*.py")))
    for target in EXTRA_COMPILE_TARGETS:
        if (root / target).exists():
            targets.append(target)
    return _dedupe_paths(targets)


def build_gate_steps(
    root: Path,
    python_executable: str = sys.executable,
    include_clean_corpus: bool = True,
    include_false_positives: bool = True,
    include_package: bool = False,
    require_package_signature: bool = False,
    include_pilot_readiness: bool = False,
) -> list[GateStep]:
    root = root.resolve()
    steps: list[GateStep] = []
    targets = compile_targets(root)
    if targets:
        steps.append(
            GateStep(
                "py_compile",
                (python_executable, "-m", "py_compile", *(str(target) for target in targets)),
                root,
            )
        )
    if (root / "tests").exists():
        steps.append(GateStep("unittest", (python_executable, "-m", "unittest", "discover", "-s", "tests"), root))
    clean_corpus = root / "validation" / "clean-corpus"
    validator = root / "scripts" / "validate_clean_corpus.py"
    if include_clean_corpus and clean_corpus.exists() and validator.exists():
        steps.append(
            GateStep(
                "clean_corpus",
                (
                    python_executable,
                    str(Path("scripts") / "validate_clean_corpus.py"),
                    str(Path("validation") / "clean-corpus"),
                    "--output",
                    str(Path("validation") / "clean-corpus-report.json"),
                ),
                root,
            )
        )
    known_clean_manifest = root / "validation" / "known-clean-manifest.json"
    false_positive_validator = root / "scripts" / "validate_false_positives.py"
    if include_false_positives and known_clean_manifest.exists() and false_positive_validator.exists():
        steps.append(
            GateStep(
                "false_positives",
                (
                    python_executable,
                    str(Path("scripts") / "validate_false_positives.py"),
                    str(Path("validation") / "known-clean-manifest.json"),
                    "--output",
                    str(Path("validation") / "false-positive-report.json"),
                ),
                root,
            )
        )
    accuracy_root = Path("validation") / "scanner-accuracy"
    if (root / accuracy_root / "fixtures.json").exists() and (root / "scripts" / "evaluate_scanner.py").exists():
        for split in ("development", "holdout"):
            steps.append(GateStep(
                f"scanner_accuracy_{split}",
                (python_executable, str(Path("scripts") / "evaluate_scanner.py"),
                 str(accuracy_root / "fixtures.json"), "--split", split,
                 "--baseline", str(accuracy_root / f"before-{split}.json"),
                 "--output", str(accuracy_root / f"after-{split}.json")),
                root,
            ))
    office_root = Path("validation") / "office-boundary"
    if (root / office_root / "fixtures.json").exists() and (root / office_root / "report.json").exists():
        steps.append(GateStep(
            "office_boundary",
            (python_executable, str(Path("scripts") / "evaluate_scanner.py"),
             str(office_root / "fixtures.json"), "--baseline", str(office_root / "report.json"),
             "--output", str(office_root / "latest.json")),
            root,
        ))
    alias_root = Path("validation") / "script-alias"
    if (root / alias_root / "fixtures.json").exists() and (root / alias_root / "report.json").exists():
        steps.append(GateStep(
            "script_alias",
            (python_executable, str(Path("scripts") / "evaluate_scanner.py"),
             str(alias_root / "fixtures.json"), "--baseline", str(alias_root / "report.json"),
             "--output", str(alias_root / "latest.json")),
            root,
        ))
    suite = root / "validation/evaluation-v1/suite-lock.json"
    suite_baseline = root / "baselines/evaluation-suite-v1/baseline-lock.json"
    if suite.exists() and suite_baseline.exists():
        steps.append(GateStep("evaluation_development", (python_executable, str(Path("scripts") / "run_evaluation_suite.py")), root))
    bundle = root / "dist" / "IronShield"
    release_validator = root / "scripts" / "validate_release_artifacts.py"
    if include_package:
        args = [python_executable, str(Path("scripts") / "validate_release_artifacts.py"), str(Path("dist") / "IronShield")]
        if require_package_signature:
            args.append("--require-signature")
        steps.append(GateStep("release_artifacts", tuple(args), root))
    if include_pilot_readiness:
        steps.append(
            GateStep(
                "pilot_readiness",
                (
                    python_executable,
                    str(Path("scripts") / "evaluate_pilot_readiness.py"),
                    str(Path("validation") / "workplace-clean-corpus-report.json"),
                    str(Path("validation") / "pilot-metrics.json"),
                ),
                root,
            )
        )
    return steps


def run_step(step: GateStep) -> int:
    print(f"\n== {step.name} ==")
    print(" ".join(step.args))
    completed = subprocess.run(step.args, cwd=step.cwd, check=False)
    return completed.returncode


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run IronShield's local offline release gate.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root. Defaults to this script's parent.")
    parser.add_argument("--python", default=sys.executable, help="Python executable to use for subprocess gates.")
    parser.add_argument("--skip-clean-corpus", action="store_true", help="Skip validation/clean-corpus even when present.")
    parser.add_argument("--skip-false-positives", action="store_true", help="Skip known-clean manifest validation even when present.")
    parser.add_argument("--require-package", action="store_true", help="Require and validate dist/IronShield release artifacts.")
    parser.add_argument("--require-package-signature", action="store_true", help="Also require a valid Authenticode package signature.")
    parser.add_argument("--require-pilot-readiness", action="store_true", help="Require workplace corpus and 30-day pilot graduation metrics.")
    args = parser.parse_args(argv)

    steps = build_gate_steps(
        args.root,
        python_executable=args.python,
        include_clean_corpus=not args.skip_clean_corpus,
        include_false_positives=not args.skip_false_positives,
        include_package=args.require_package or args.require_package_signature,
        require_package_signature=args.require_package_signature,
        include_pilot_readiness=args.require_pilot_readiness,
    )
    if not steps:
        print("No release gate steps were found.")
        return 1

    for step in steps:
        result = run_step(step)
        if result != 0:
            print(f"Release gate failed at {step.name} with exit code {result}.")
            return result
    print("\nRelease gate passed.")
    return 0


def _dedupe_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    deduped: list[Path] = []
    for path in paths:
        key = str(path).casefold()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(path)
    return deduped


if __name__ == "__main__":
    raise SystemExit(main())
