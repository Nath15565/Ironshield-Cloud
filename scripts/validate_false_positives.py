from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ironshield.false_positive import build_false_positive_report, write_false_positive_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate named known-clean files against IronShield false-positive policy.")
    parser.add_argument("manifest", type=Path, help="Known-clean manifest JSON file.")
    parser.add_argument("--output", type=Path, help="Optional JSON report output path.")
    args = parser.parse_args()

    report = build_false_positive_report(args.manifest)
    if args.output:
        write_false_positive_report(args.output, report)
    print(f"False-positive validation: items={len(report.items)} failed={report.failed_count}")
    for item in report.items:
        score = "n/a" if item.final_score is None else str(item.final_score)
        raw = "n/a" if item.raw_score is None else str(item.raw_score)
        status = "PASS" if item.passed else "FAIL"
        print(f"- {status} score={score} raw={raw} max={item.item.expected_max_score}: {item.item.label or item.item.path}")
        if item.error:
            print(f"  error: {item.error}")
        for conflict in item.conflicts:
            print(f"  {conflict}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
