"""Offline labelled evaluation. Fixture strings are inspected, never executed."""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import time
import stat
from dataclasses import asdict
from statistics import median
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from .cache import ScanCache
from .download_origin import zone_identifier_cache_token
from .models import utc_now_iso
from .scanner import ArchiveLimits, MalwareRiskScanner, ScannerConfig


def fixture_bytes(spec: dict[str, Any]) -> bytes:
    if "entries" in spec:
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_STORED) as archive:
            for entry in spec["entries"]:
                info = zipfile.ZipInfo(entry["name"], (2020, 1, 1, 0, 0, 0))
                archive.writestr(info, fixture_bytes(entry))
        return stream.getvalue()
    if "hex" in spec:
        data = bytes.fromhex(spec["hex"])
    else:
        data = spec["text"].encode(spec.get("encoding", "utf-8"))
    count = spec.get("repeat", 1)
    if not isinstance(count, int) or count < 0 or len(data) * count > 64 * 1024 * 1024:
        raise ValueError("Fixture repeat exceeds the 64 MiB limit or is invalid.")
    return data * count


def evaluate_manifest(manifest_path: Path, threshold: int = 25, split: str | None = None) -> dict[str, Any]:
    if not 1 <= threshold <= 100:
        raise ValueError("Threshold must be between 1 and 100.")
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = []
    seen = set()
    began = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="ironshield-evaluation-") as tmp:
        for case in payload["cases"]:
            if case["id"] in seen:
                raise ValueError(f"Duplicate case id: {case['id']}")
            seen.add(case["id"])
            if case["label"] not in {"benign", "suspicious_pattern", "malicious", "inspection_gap", "observation"}:
                raise ValueError(f"Unknown label: {case['label']}")
            if split and case["split"] != split:
                continue
            if not case.get("provenance"):
                raise ValueError(f"Missing label provenance: {case['id']}")
            profile = case.get("profile", payload.get("profile", "controlled"))
            if profile not in {"controlled", "default"}:
                raise ValueError(f"Unknown scan profile: {profile}")
            options = {"use_signature_check": False, "suspicious_path_markers": ()} if profile == "controlled" else {}
            config = ScannerConfig(
                **options, cache_enabled=False,
                max_static_analysis_bytes=case.get("analysis_bytes", 5 * 1024 * 1024),
                archive_limits=ArchiveLimits(**case.get("archive_limits", {})),
            )
            configuration = _json_config(asdict(config))
            config_hash = hashlib.sha256(json.dumps(configuration, sort_keys=True).encode()).hexdigest()
            scanner = MalwareRiskScanner(config, cache=ScanCache(Path(tmp) / "unused-cache.json"))
            origin_token = None
            if "path" in case:
                path = manifest_path.parent / case["path"]
                # Inspect the lexical path first so resolution cannot hide a link.
                for part in (path, *path.parents):
                    if part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                        raise ValueError(f"Linked evaluation input refused: {case['id']}")
                path = path.resolve()
                origin_token = zone_identifier_cache_token(path)
                digest = _file_hash(path)
                if digest != case["sha256"]:
                    raise ValueError(f"Ground-truth file changed: {case['id']}")
                scan_started = time.perf_counter()
                finding = scanner.scan_file(path, use_cache=False)
                elapsed_ms = (time.perf_counter() - scan_started) * 1000
                if finding.sha256 != digest and not finding.error:
                    raise ValueError(f"Evaluation input changed during scan: {case['id']}")
                if zone_identifier_cache_token(path) != origin_token:
                    raise ValueError(f"Origin metadata changed during scan: {case['id']}")
            else:
                if case["label"] == "malicious":
                    raise ValueError("Malicious labels require a hash-pinned external file and provenance.")
                data = fixture_bytes(case)
                digest = hashlib.sha256(data).hexdigest()
                if case.get("sha256", digest) != digest:
                    raise ValueError(f"Fixture content changed: {case['id']}")
                scan_started = time.perf_counter()
                finding = scanner.scan_bytes(data, case["name"], case["name"])
                elapsed_ms = (time.perf_counter() - scan_started) * 1000
            findings = [finding]
            index = 0
            while index < len(findings):
                findings.extend(findings[index].children)
                index += 1
            flagged = any(item.risk_score >= threshold for item in findings)
            status = getattr(finding, "inspection_status", "unreported")
            expected_codes = set(case.get("expected_reasons", []))
            codes = sorted({reason.code for item in findings for reason in item.reasons})
            rows.append({
                "id": case["id"], "split": case["split"], "label": case["label"],
                "family": case.get("family", "legacy"), "profile": profile,
                "configuration": configuration, "configuration_sha256": config_hash,
                "scan_ms": round(elapsed_ms, 3),
                "origin_metadata_token": origin_token,
                "signature_status": finding.signature_status, "signer": finding.signer,
                "file_type": Path(case.get("name", case.get("path", ""))).suffix.lower() or "(none)",
                "provenance": case["provenance"], "sha256": digest,
                "score": finding.risk_score, "raw_score": finding.raw_score,
                "flagged": flagged, "inspection_status": status,
                "inspection_limits": getattr(finding, "inspection_limits", []),
                "reason_codes": codes, "missing_expected_reasons": sorted(expected_codes - set(codes)),
                "expected_inspection": case.get("expected_inspection"),
                "inspection_expectation_missed": bool(case.get("expected_inspection") and status != case["expected_inspection"]),
                "error": finding.error,
            })
    if not rows:
        raise ValueError("Evaluation selected no cases.")
    groups: dict[str, list] = defaultdict(list)
    for row in rows:
        groups[f"split:{row['split']}"].append(row)
        groups[f"type:{row['file_type']}"].append(row)
        groups[f"family:{row['family']}"].append(row)
    return {
        "schema": "ironshield.scanner-evaluation.v1", "generated_at": utc_now_iso(),
        "threshold": threshold, "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "evaluation_version": 2, "wall_seconds": round(time.perf_counter() - began, 6),
        "limitations": [
            "Suspicious-pattern fixtures are inert rule checks, not verified malware or a RAT detection-rate estimate.",
            "Controlled profile disables signatures and path scoring; default profile retains them. Both disable cache reuse. Configuration is recorded per case.",
            "Observation labels have no asserted security ground truth and are excluded from benign/malicious accuracy metrics.",
            "Scan time covers the scanner call only, excluding fixture generation and preflight hashing; small timings are noisy and are not a detection-quality score.",
            "No known-clean hashes are passed into scoring. Labels are evaluation ground truth only.",
            "Completed means bounded static checks finished, never proof that a file is safe.",
        ],
        "metrics": _metrics(rows), "groups": {key: _metrics(value) for key, value in sorted(groups.items())},
        "cases": rows,
    }


def _metrics(rows: list[dict]) -> dict:
    benign = [row for row in rows if row["label"] == "benign"]
    patterns = [row for row in rows if row["label"] == "suspicious_pattern"]
    malicious = [row for row in rows if row["label"] == "malicious"]
    return {
        "count": len(rows), "benign_count": len(benign),
        "benign_flagged": sum(row["flagged"] for row in benign),
        "benign_flag_rate": sum(row["flagged"] for row in benign) / len(benign) if benign else None,
        "pattern_count": len(patterns), "patterns_flagged": sum(row["flagged"] for row in patterns),
        "patterns_missed": sum(not row["flagged"] for row in patterns),
        "pattern_evidence_missed": sum(not row["flagged"] or bool(row["missing_expected_reasons"]) for row in patterns),
        "observation_count": sum(row["label"] == "observation" for row in rows),
        "observations_flagged": sum(row["flagged"] for row in rows if row["label"] == "observation"),
        "malicious_count": len(malicious), "malicious_missed": sum(not row["flagged"] for row in malicious),
        "malicious_recall": sum(row["flagged"] for row in malicious) / len(malicious) if malicious else None,
        "inspection_gaps": sum(row["inspection_status"] in {"partial", "unreadable"} for row in rows),
        "unreported_coverage": sum(row["inspection_status"] == "unreported" for row in rows),
        "missing_reason_cases": sum(bool(row["missing_expected_reasons"]) for row in rows),
        "inspection_expectations_missed": sum(row.get("inspection_expectation_missed", False) for row in rows),
        "errors": sum(bool(row["error"]) for row in rows),
        "scan_ms_total": round(sum(row.get("scan_ms", 0) for row in rows), 3),
        "scan_ms_median": round(median(row.get("scan_ms", 0) for row in rows), 3),
        "scan_ms_max": max(row.get("scan_ms", 0) for row in rows),
    }


def _json_config(value):
    if isinstance(value, dict):
        return {key: _json_config(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if isinstance(value, (list, tuple)):
        return [_json_config(item) for item in value]
    return value


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compare_reports(current: dict, baseline: dict, *, strict_expectations: bool = False) -> list[str]:
    """Fail incomparable runs; preserve known baseline misses for a regression gate."""
    for key in ("manifest_sha256", "threshold"):
        if current[key] != baseline[key]:
            raise ValueError(f"Baseline and current {key} differ.")
    previous = {row["id"]: row for row in baseline["cases"]}
    present = {row["id"]: row for row in current["cases"]}
    if len(previous) != len(baseline["cases"]) or len(present) != len(current["cases"]) or previous.keys() != present.keys():
        raise ValueError("Baseline and current case membership differ or contain duplicate ids.")
    failures = []
    for case_id, row in present.items():
        old = previous[case_id]
        for key in ("sha256", "label", "split", "configuration_sha256", "origin_metadata_token", "signature_status", "signer"):
            if key in old and old[key] != row.get(key):
                raise ValueError(f"Case {case_id}: {key} changed; baseline is not comparable.")
        if row["label"] == "benign" and row["flagged"] and not old["flagged"]:
            failures.append(f"New false alarm: {case_id}")
        if row["label"] in {"suspicious_pattern", "malicious"} and old["flagged"] and not row["flagged"]:
            failures.append(f"Lost detection: {case_id}")
        missing = set(row["missing_expected_reasons"])
        if missing and (strict_expectations or missing - set(old["missing_expected_reasons"])):
            failures.append(f"Missing expected evidence: {case_id}")
        if row["error"]:
            failures.append(f"Read failure: {case_id}")
        if row.get("inspection_expectation_missed") and (strict_expectations or not old.get("inspection_expectation_missed")):
            failures.append(f"Inspection expectation changed: {case_id}")
        if old["inspection_status"] in {"partial", "unreadable"} and row["inspection_status"] not in {"partial", "unreadable"}:
            failures.append(f"Inspection gap disappeared; verify new coverage before rebaselining: {case_id}")
        if old["inspection_status"] == "completed" and row["inspection_status"] != "completed":
            failures.append(f"Inspection coverage changed: {case_id}")
        if strict_expectations and row["label"] == "inspection_gap" and row["inspection_status"] not in {"partial", "unreadable"}:
            failures.append(f"Unreported inspection gap: {case_id}")
    return failures
