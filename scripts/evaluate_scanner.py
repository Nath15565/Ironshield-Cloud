from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ironshield.evaluation import evaluate_manifest, compare_reports
from ironshield.safe_io import safe_write_text


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate labelled files or inert fixtures without executing them.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--split")
    parser.add_argument("--baseline", type=Path, help="Fail on new false alarms, lost pattern detections, missing reasons, or unreported gaps.")
    args = parser.parse_args()
    report = evaluate_manifest(args.manifest, split=args.split)
    failures = []
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        failures = compare_reports(report, baseline, strict_expectations=True)
    report["regressions"] = failures
    args.output.parent.mkdir(parents=True, exist_ok=True)
    safe_write_text(args.output, json.dumps(report, indent=2))
    print(json.dumps({"metrics": report["metrics"], "regressions": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
