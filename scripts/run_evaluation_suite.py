"""Versioned, read-only evaluation with explicit baseline capture and reserved runs."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.evaluation import evaluate_manifest, compare_reports, _file_hash


def verify_snapshot(folder: Path):
    manifest = json.loads((folder / "snapshot-manifest.json").read_text(encoding="utf-8"))
    expected = {item["path"]:item for item in manifest["files"]}
    actual = {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file() and path != folder / "snapshot-manifest.json"}
    if actual != expected.keys():
        raise ValueError("Frozen snapshot membership changed.")
    for name, record in expected.items():
        path = folder / name
        if path.stat().st_size != record["size"] or _file_hash(path) != record["sha256"]:
            raise ValueError(f"Frozen snapshot changed: {name}")
    return len(expected)


def load_locked_manifests(folder: Path):
    lock_path = folder / "suite-lock.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    manifests = {}
    seen_ids, seen_bytes, families = {}, {}, {}
    for name, record in lock["manifests"].items():
        path = folder / record["file"]
        if path.parent != folder or _file_hash(path) != record["sha256"]:
            raise ValueError(f"Locked manifest changed: {name}")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if len(payload["cases"]) != record["cases"]:
            raise ValueError(f"Case count changed: {name}")
        manifests[name] = path
        if name not in {"development", "reserved"}:
            continue
        for case in payload["cases"]:
            if case["id"] in seen_ids:
                raise ValueError("Duplicate synthetic case id")
            seen_ids[case["id"]] = name
            for value, registry in ((case["sha256"], seen_bytes), (case["family"], families)):
                if value in registry and registry[value] != name:
                    raise ValueError("Development/reserved fixture leakage")
                registry[value] = name
    return lock, manifests


def summary_markdown(reports, comparisons, frozen_files):
    lines = ["# IronShield evaluation suite v1", "",
             "The scanner was evaluated without executing any fixture or sampled file. Reserved results are release-check evidence, not a blind or independent malware benchmark.", "",
             f"Frozen scanner snapshot verified: {frozen_files} files.", "",
             "| Set | Cases | Benign flagged | Patterns missed (threshold) | Pattern evidence missed | Observations flagged | Partial/unreadable | Errors | Scan time |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for name,report in reports.items():
        m=report["metrics"]
        lines.append(f"| {name} | {m['count']} | {m['benign_flagged']}/{m['benign_count']} | {m['patterns_missed']}/{m['pattern_count']} | {m['pattern_evidence_missed']}/{m['pattern_count']} | {m['observations_flagged']}/{m['observation_count']} | {m['inspection_gaps']} | {m['errors']} | {m['scan_ms_total']/1000:.3f}s |")
    lines += ["", "Zero denominators mean not applicable. Observation files have no asserted security labels and are excluded from accuracy counts. Scan time covers scanner calls, including hashing inside the scanner, but excludes fixture generation and preflight input hashing. Single-run timing is noisy.", "",
              "## Cases to investigate", ""]
    for name, report in reports.items():
        for row in report["cases"]:
            issues=[]
            if row["label"]=="benign" and row["flagged"]: issues.append("benign fixture flagged")
            if row["label"]=="suspicious_pattern" and not row["flagged"]: issues.append("pattern below review threshold")
            if row["missing_expected_reasons"]: issues.append("missing expected reasons: " + ", ".join(row["missing_expected_reasons"]))
            if row["inspection_expectation_missed"]: issues.append("inspection expectation missed")
            if row["error"]: issues.append("scan read error")
            if issues: lines.append(f"- `{name}/{row['id']}` — score {row['score']}: {'; '.join(issues)}.")
    lines += ["", "## Regression comparison", ""]
    if comparisons:
        for name, failures in comparisons.items():
            lines.append(f"- {name}: " + ("; ".join(failures) if failures else "no new regressions against the frozen evaluation baseline; known misses remain visible above."))
    else: lines.append("Initial baseline capture. Existing misses are recorded, not treated as new regressions.")
    lines += ["", "No verified malicious samples were evaluated. Pattern success is not RAT recall. A low score or completed bounded scan is not proof of file safety.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite",type=Path,default=ROOT/"validation/evaluation-v1")
    parser.add_argument("--baseline",type=Path,default=ROOT/"baselines/evaluation-suite-v1")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--include-reserved",action="store_true",help="Use only for a planned release check after development changes are complete.")
    parser.add_argument("--include-local",action="store_true",help="Read the 37 exact hash-pinned local reference/observation paths.")
    parser.add_argument("--record-baseline",action="store_true",help="Create an initial baseline; refuses to overwrite an existing baseline.")
    args=parser.parse_args(argv)
    lock, manifests = load_locked_manifests(args.suite)
    frozen_files = verify_snapshot(ROOT/lock["frozen_scanner"])
    selected=["development"]
    if args.include_reserved: selected.append("reserved")
    if args.include_local: selected += ["local-reference","local-observations"]
    if args.record_baseline and args.baseline.exists():
        raise ValueError("Evaluation baseline exists; refusing overwrite.")
    lock_hash=_file_hash(args.suite/"suite-lock.json")
    if not args.record_baseline:
        record=json.loads((args.baseline/"baseline-lock.json").read_text())
        if record["suite_lock_sha256"] != lock_hash:
            raise ValueError("Suite lock differs from the captured baseline.")
        if record["frozen_scanner_manifest_sha256"] != _file_hash(ROOT/lock["frozen_scanner"]/"snapshot-manifest.json"):
            raise ValueError("Frozen scanner manifest differs from the captured baseline.")
        for name in selected:
            if _file_hash(args.baseline/(name+".json")) != record["report_hashes"][name]:
                raise ValueError("Evaluation baseline report changed: " + name)
    output=args.output or args.suite/"runs"/datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    if output.exists():
        raise ValueError("Output folder exists; refusing to overwrite previous results.")
    output.mkdir(parents=True)
    os.environ["IRONSHIELD_HOME"]=str(ROOT/"build/evaluation-suite/app-data")
    reports, comparisons={},{}
    for name in selected:
        report=evaluate_manifest(manifests[name])
        if not args.record_baseline:
            prior=json.loads((args.baseline/(name+".json")).read_text())
            comparisons[name]=compare_reports(report,prior)
        reports[name]=report
        (output/(name+".json")).write_text(json.dumps(report,indent=2),encoding="utf-8")
        print(json.dumps({"set":name,"metrics":report["metrics"],"regressions":comparisons.get(name,[]) }),flush=True)
    if args.record_baseline:
        if any(report["metrics"]["errors"] for report in reports.values()):
            raise ValueError("Cannot capture a baseline with scan errors.")
        args.baseline.mkdir(parents=True)
        hashes={}
        for name,report in reports.items():
            path=args.baseline/(name+".json")
            path.write_text(json.dumps(report,indent=2),encoding="utf-8")
            hashes[name]=_file_hash(path)
        (args.baseline/"baseline-lock.json").write_text(json.dumps(dict(suite_lock_sha256=lock_hash,
            frozen_scanner_manifest_sha256=_file_hash(ROOT/lock["frozen_scanner"]/"snapshot-manifest.json"),
            report_hashes=hashes),indent=2),encoding="utf-8")
    (output/"summary.md").write_text(summary_markdown(reports,comparisons,frozen_files),encoding="utf-8")
    print("Evaluation report: " + str(output/"summary.md"))
    return int(any(comparisons.values()))


if __name__=="__main__": raise SystemExit(main())
