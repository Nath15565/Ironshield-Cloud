from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cache import ScanCache
from .models import ScanFinding, utc_now_iso
from .rules_catalog import strong_reason_codes
from .safe_io import safe_write_text
from .scanner import MalwareRiskScanner, ScannerConfig
from .utils import sha256_file


MANIFEST_SCHEMA = "ironshield.known-clean-manifest.v1"
REPORT_SCHEMA = "ironshield.false-positive-report.v1"


@dataclass(frozen=True)
class KnownCleanItem:
    path: Path
    sha256: str | None = None
    label: str = ""
    expected_max_score: int = 24
    notes: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], base_dir: Path) -> "KnownCleanItem":
        raw_path = Path(str(data.get("path", "")))
        path = raw_path if raw_path.is_absolute() else base_dir / raw_path
        sha256 = data.get("sha256")
        return cls(
            path=path,
            sha256=str(sha256).casefold() if sha256 else None,
            label=str(data.get("label", raw_path.name)),
            expected_max_score=int(data.get("expected_max_score", 24)),
            notes=str(data.get("notes", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "label": self.label,
            "expected_max_score": self.expected_max_score,
            "notes": self.notes,
        }


@dataclass
class FalsePositiveItemResult:
    item: KnownCleanItem
    exists: bool
    passed: bool
    sha256: str | None = None
    sha256_matches: bool | None = None
    raw_score: int | None = None
    final_score: int | None = None
    risk_level: str | None = None
    reasons: list[dict[str, Any]] = field(default_factory=list)
    adjustments: list[dict[str, Any]] = field(default_factory=list)
    signature_status: str | None = None
    signer: str | None = None
    file_profile: dict[str, Any] = field(default_factory=dict)
    conflicts: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.item.path),
            "label": self.item.label,
            "expected_max_score": self.item.expected_max_score,
            "notes": self.item.notes,
            "exists": self.exists,
            "passed": self.passed,
            "sha256": self.sha256,
            "sha256_matches": self.sha256_matches,
            "raw_score": self.raw_score,
            "final_score": self.final_score,
            "risk_level": self.risk_level,
            "reasons": self.reasons,
            "adjustments": self.adjustments,
            "signature_status": self.signature_status,
            "signer": self.signer,
            "file_profile": self.file_profile,
            "conflicts": self.conflicts,
            "error": self.error,
        }


@dataclass
class FalsePositiveReport:
    manifest_path: str
    items: list[FalsePositiveItemResult]
    generated_at: str = field(default_factory=utc_now_iso)

    @property
    def passed(self) -> bool:
        return all(item.passed for item in self.items)

    @property
    def failed_count(self) -> int:
        return sum(1 for item in self.items if not item.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "generated_at": self.generated_at,
            "manifest_path": self.manifest_path,
            "passed": self.passed,
            "failed_count": self.failed_count,
            "items": [item.to_dict() for item in self.items],
        }


def load_known_clean_manifest(path: Path) -> list[KnownCleanItem]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"Unsupported known-clean manifest schema: {data.get('schema')!r}")
    base_dir = Path(path).resolve().parent
    items = data.get("items")
    if not isinstance(items, list):
        raise ValueError("Known-clean manifest must contain an items list.")
    return [KnownCleanItem.from_dict(item, base_dir) for item in items]


def build_false_positive_report(manifest_path: Path, scanner: MalwareRiskScanner | None = None) -> FalsePositiveReport:
    manifest_path = Path(manifest_path)
    items = load_known_clean_manifest(manifest_path)
    known_hashes = {item.sha256 for item in items if item.sha256}
    normalized_hashes = {value for value in known_hashes if value}
    if scanner is None:
        scanner = MalwareRiskScanner(
            ScannerConfig(known_clean_hashes=normalized_hashes, cache_enabled=False),
            cache=ScanCache(manifest_path.parent / ".false-positive-cache.json"),
        )
    else:
        scanner.config.known_clean_hashes.update(normalized_hashes)
    results = [_scan_known_clean_item(item, scanner) for item in items]
    return FalsePositiveReport(manifest_path=str(manifest_path), items=results)


def write_false_positive_report(path: Path, report: FalsePositiveReport) -> Path:
    safe_write_text(path, json.dumps(report.to_dict(), indent=2))
    return path


def _scan_known_clean_item(item: KnownCleanItem, scanner: MalwareRiskScanner) -> FalsePositiveItemResult:
    if not item.path.exists():
        return FalsePositiveItemResult(
            item=item,
            exists=False,
            passed=False,
            error="Known-clean file is missing.",
        )
    try:
        actual_sha256 = sha256_file(item.path)
    except OSError as exc:
        return FalsePositiveItemResult(item=item, exists=True, passed=False, error=str(exc))
    sha_matches = None
    if item.sha256:
        sha_matches = actual_sha256.casefold() == item.sha256.casefold()
    finding = scanner.scan_file(item.path, use_cache=False)
    conflicts = _strong_reason_codes_recursive(finding)
    passed = (
        not finding.error
        and finding.risk_score <= item.expected_max_score
        and (sha_matches is not False)
        and not conflicts
    )
    if conflicts:
        conflicts = [f"Known-clean conflict: strong malicious reason {code} triggered." for code in conflicts]
    return FalsePositiveItemResult(
        item=item,
        exists=True,
        passed=passed,
        sha256=actual_sha256,
        sha256_matches=sha_matches,
        raw_score=finding.raw_score if finding.raw_score is not None else finding.risk_score,
        final_score=finding.risk_score,
        risk_level=finding.risk_level,
        reasons=[reason.to_dict() for reason in finding.reasons],
        adjustments=[adjustment.to_dict() for adjustment in finding.score_adjustments],
        signature_status=finding.signature_status,
        signer=finding.signer,
        file_profile=finding.file_profile,
        conflicts=conflicts,
        error=finding.error,
    )


def _strong_reason_codes_recursive(finding: ScanFinding) -> list[str]:
    codes = set(strong_reason_codes(finding.reasons))
    for child in finding.children:
        codes.update(_strong_reason_codes_recursive(child))
    return sorted(codes)
