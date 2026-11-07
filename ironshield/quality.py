from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .models import ScanFinding, utc_now_iso
from .safe_io import safe_write_text
from .scanner import MalwareRiskScanner


@dataclass
class CleanCorpusReport:
    roots: list[str]
    threshold: int
    scanned_count: int
    cached_count: int
    total_count: int
    flagged: list[ScanFinding] = field(default_factory=list)
    generated_at: str = field(default_factory=utc_now_iso)
    incomplete: list[ScanFinding] = field(default_factory=list)
    observed_max_score: int = 0

    @property
    def flagged_count(self) -> int:
        return len(self.flagged)

    @property
    def max_score(self) -> int:
        return max(self.observed_max_score, max((finding.risk_score for finding in self.flagged), default=0))

    @property
    def passed(self) -> bool:
        return self.flagged_count == 0 and not self.incomplete and self.total_count > 0

    def to_dict(self) -> dict:
        return {
            "schema": "ironshield.clean-corpus-report.v1",
            "generated_at": self.generated_at,
            "roots": self.roots,
            "threshold": self.threshold,
            "scanned_count": self.scanned_count,
            "cached_count": self.cached_count,
            "total_count": self.total_count,
            "flagged_count": self.flagged_count,
            "max_score": self.max_score,
            "passed": self.passed,
            "flagged": [finding.to_dict() for finding in self.flagged],
            "incomplete_count": len(self.incomplete),
            "incomplete": [finding.to_dict() for finding in self.incomplete],
        }


def build_clean_corpus_report(
    paths: list[Path],
    scanner: MalwareRiskScanner | None = None,
    threshold: int = 25,
    recursive: bool = True,
) -> CleanCorpusReport:
    scanner = scanner or MalwareRiskScanner()
    summary = scanner.scan_paths(paths, recursive=recursive)
    all_findings = _flatten_findings(summary.findings)
    flagged = [finding for finding in all_findings if finding.risk_score >= threshold]
    flagged.sort(key=lambda finding: (-finding.risk_score, finding.display_path.casefold()))
    return CleanCorpusReport(
        roots=[str(path) for path in paths],
        threshold=threshold,
        scanned_count=summary.scanned_count,
        cached_count=summary.cached_count,
        total_count=summary.total_count,
        flagged=flagged,
        incomplete=[finding for finding in all_findings if finding.inspection_status != "completed"],
        observed_max_score=max((finding.risk_score for finding in all_findings), default=0),
    )


def write_clean_corpus_report(path: Path, report: CleanCorpusReport) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    safe_write_text(path, json.dumps(report.to_dict(), indent=2))
    return path


def _flatten_findings(findings: list[ScanFinding]) -> list[ScanFinding]:
    flattened: list[ScanFinding] = []
    for finding in findings:
        flattened.append(finding)
        flattened.extend(_flatten_findings(finding.children))
    return flattened
