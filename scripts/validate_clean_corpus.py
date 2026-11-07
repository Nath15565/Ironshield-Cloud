from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ironshield.quality import build_clean_corpus_report, write_clean_corpus_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a known-clean corpus against IronShield scanner rules.")
    parser.add_argument("paths", nargs="+", help="Known-clean files or folders to scan.")
    parser.add_argument("--threshold", type=int, default=25, help="Flag findings at or above this score. Default: 25.")
    parser.add_argument("--output", type=Path, help="Optional JSON report output path.")
    parser.add_argument("--no-recursive", action="store_true", help="Do not recursively scan folders.")
    args = parser.parse_args()

    report = build_clean_corpus_report(
        [Path(path) for path in args.paths],
        threshold=args.threshold,
        recursive=not args.no_recursive,
    )
    if args.output:
        write_clean_corpus_report(args.output, report)
    print(
        f"Clean corpus: scanned={report.scanned_count} cached={report.cached_count} "
        f"flagged={report.flagged_count} incomplete={len(report.incomplete)} threshold={report.threshold} max_score={report.max_score}"
    )
    if report.flagged:
        for finding in report.flagged[:20]:
            print(f"- {finding.risk_score} {finding.risk_level}: {finding.display_path} ({finding.reason_summary})")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
