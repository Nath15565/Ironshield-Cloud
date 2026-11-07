from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path
from typing import Sequence

from .models import utc_now_iso
from .file_safety import validate_output
from .redaction import redact
from .operations import endpoint_status, export_support_bundle, log_operation, prune_old_logs
from .paths import app_data_dir
from .policy import PolicyError, fail_safe_policy, load_policy
from .scanner import MalwareRiskScanner, ScannerConfig


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ironshield", description="IronShield managed endpoint commands.")
    parser.add_argument("--policy", type=Path, help="Explicit ironshield.policy.v1 file.")
    commands = parser.add_subparsers(dest="command", required=True)

    health = commands.add_parser("health", help="Report endpoint, policy, storage, Defender, and package health.")
    health.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    health_score = commands.add_parser(
        "health-score",
        help="Calculate the ironshield.health.v1 personal security assessment.",
    )
    health_score.add_argument(
        "--json",
        action="store_true",
        help="Print the immutable ironshield.health.v1 assessment as JSON.",
    )

    scan = commands.add_parser("scan", help="Run a bounded static scan.")
    scan.add_argument("paths", nargs="*", type=Path)
    scan.add_argument("--profile", choices=("workplace-pilot",), default="workplace-pilot")
    scan.add_argument("--no-recursive", action="store_true")
    scan.add_argument("--workers", type=int, choices=range(1, 9), default=4,
                      help="Maximum concurrent file inspections (default 4; 1 for sequential inspection).")
    scan.add_argument("--json", action="store_true", help="Print the scan result as JSON.")
    scan.add_argument("--output", type=Path, help="Write JSON output atomically.")

    joint = commands.add_parser("check-file", help="Check one file with IronShield and Defender. Defender may quarantine or remove threats under its existing policy.")
    joint.add_argument("path", type=Path)
    joint.add_argument("--json", action="store_true")
    joint.add_argument("--output", type=Path, help="Write the combined JSON result.")
    refresh = commands.add_parser("refresh-check", help="Refresh a saved combined check by ID without launching another Defender scan.")
    refresh.add_argument("check_id")
    refresh.add_argument("--json", action="store_true")
    refresh.add_argument("--output", type=Path)

    companion = commands.add_parser("windows", help="Windows evidence and Defender-owned operations.")
    companion.add_argument("operation", choices=("collect", "latest", "quick", "full", "update", "offline"))
    companion.add_argument("--json", action="store_true")
    companion.add_argument("--confirm-restart", action="store_true", help="Explicitly allow Windows to restart for an offline scan.")

    support = commands.add_parser("export-support-bundle", help="Export metadata-only diagnostic information.")
    support.add_argument("destination", nargs="?", type=Path)

    posture = commands.add_parser("posture", help="Collect and inspect read-only Windows security posture snapshots.")
    posture_commands = posture.add_subparsers(dest="posture_command", required=True)
    posture_collect = posture_commands.add_parser("collect", help="Collect one immutable posture snapshot.")
    posture_collect.add_argument("--json", action="store_true", help="Print the full snapshot and detected changes as JSON.")
    posture_collect.add_argument("--timeout", type=float, default=90.0, help="Cooperative collection timeout in seconds.")
    posture_history = posture_commands.add_parser("history", help="List stored posture snapshots and audit integrity.")
    posture_history.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    posture_compare = posture_commands.add_parser("compare", help="Compare any two stored posture snapshot IDs.")
    posture_compare.add_argument("older", help="Older snapshot ID.")
    posture_compare.add_argument("newer", help="Newer snapshot ID.")
    posture_compare.add_argument("--json", action="store_true", help="Print machine-readable JSON.")

    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        policy = fail_safe_policy(str(exc))
        if args.command != "health":
            print(str(exc), file=sys.stderr)
            return 3

    prune_old_logs(policy.finding_metadata_retention_days)
    if args.command == "windows":
        from .windows_companion import collect, save_snapshot, load_latest, run_action
        try:
            if args.operation == "collect":
                result = collect()
                save_snapshot(result, app_data_dir(), policy.detailed_evidence_retention_days)
                code = 0 if all(s["status"] == "Collected" for s in result["sections"].values()) else 10
            elif args.operation == "latest":
                result = load_latest(app_data_dir(), policy.detailed_evidence_retention_days)
                code = 0 if result else 4
            else:
                log_operation("defender_operation_requested", details={"action": args.operation})
                result = run_action(args.operation, policy, confirm_restart=args.confirm_restart)
                log_operation("defender_operation_returned", details={"action": args.operation, "status": result["status"]})
                code = 0 if result["status"] == "command_returned" else 6
            print(json.dumps(redact(result) if policy.redact_sensitive_exports else result, indent=2))
            return code
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(str(exc), file=sys.stderr)
            return 4
    if args.command == "health":
        status = endpoint_status(policy)
        log_operation("health_check", level="info" if status["healthy"] else "error", details={"healthy": status["healthy"]})
        if args.json:
            print(json.dumps(status, indent=2))
        else:
            print(f"IronShield {status['app_version']} health: {'OK' if status['healthy'] else 'ERROR'}")
            print(f"Policy: {policy.policy_version} ({policy.mode})")
            print(f"Storage: {status['storage']['root']}")
            print(f"Defender: {status['defender'].get('AMRunningMode', status['defender'].get('status'))}")
        return 0 if status["healthy"] else 2
    if args.command == "health-score":
        return _health_score(args, policy)
    if args.command == "scan":
        return _scan(args, policy)
    if args.command in {"check-file", "refresh-check"}:
        from .joint_check import run_joint_check, refresh_joint_check, load_check, save_result, result_text
        from .joint_review import ingest_joint_check
        from .workspace import WorkspaceStore
        from .safe_io import safe_write_text
        original = None
        if args.command == "refresh-check":
            try:
                original = load_check(app_data_dir(), args.check_id, policy.detailed_evidence_retention_days)
                args.path = Path(original["path"])
            except (OSError, ValueError) as exc:
                print(str(exc), file=sys.stderr)
                return 4
        try:
            if args.output:
                validate_output(args.output, [args.path], protected_root=app_data_dir())
        except (OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 4
        result = refresh_joint_check(original, policy) if original else run_joint_check(args.path, policy)
        try:
            save_result(result, app_data_dir(), policy.detailed_evidence_retention_days)
            ingest_joint_check(WorkspaceStore(app_data_dir() / "workspace.json"), result)
        except (OSError, ValueError) as exc:
            print("Could not save combined evidence: " + str(exc), file=sys.stderr)
            return 4
        exported = redact(result) if policy.redact_sensitive_exports else result
        if args.output:
            validate_output(args.output, [args.path], protected_root=app_data_dir())
            safe_write_text(args.output, json.dumps(exported, indent=2))
        print(json.dumps(exported, indent=2) if args.json else result_text(result))
        return 0 if result.get("refresh_status", "completed") == "completed" and result["defender"]["status"] in {"no_matching_detection_reported", "detection_reported"} and result["file_state"] not in {"changed", "unverified"} else 6
    if args.command == "export-support-bundle":
        destination = args.destination or Path.cwd() / f"IronShield-Support-{_safe_stamp()}.zip"
        result = export_support_bundle(destination, policy)
        log_operation("support_bundle_exported", details={"destination": str(result)})
        print(result)
        return 0
    if args.command == "posture":
        return _posture(args)
    return 1


def _scan(args: argparse.Namespace, policy) -> int:
    paths = list(args.paths)
    if not paths:
        downloads = Path.home() / "Downloads"
        paths = [downloads]
    denied = [str(path) for path in paths if not policy.permits_scan_path(path)]
    if denied:
        print(f"Policy does not permit scan path(s): {', '.join(denied)}", file=sys.stderr)
        return 4
    missing = [str(path) for path in paths if not path.exists()]
    if missing:
        print(f"Scan path(s) do not exist: {', '.join(missing)}", file=sys.stderr)
        return 4
    try:
        if args.output:
            validate_output(args.output, paths, protected_root=app_data_dir())
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 4
    config = ScannerConfig()
    config.archive_limits.timeout_seconds = float(policy.max_archive_seconds)
    scanner = MalwareRiskScanner(config=config, policy=policy, max_workers=getattr(args, "workers", 4))
    cancel = threading.Event()
    timer = threading.Timer(policy.max_scan_seconds, cancel.set)
    timer.daemon = True
    timer.start()
    log_operation("scan_started", details={"roots": [str(path) for path in paths], "profile": args.profile})
    try:
        summary = scanner.scan_paths(paths, recursive=not args.no_recursive, cancel_event=cancel)
    except Exception as exc:
        log_operation("scan_failed", level="error", details={"error": str(exc)})
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 5
    finally:
        timer.cancel()
    payload = {
        "schema": "ironshield.managed-scan.v1",
        "generated_at": utc_now_iso(),
        "policy_version": policy.policy_version,
        "mode": policy.mode,
        "profile": args.profile,
        "summary": summary.to_dict(),
    }
    if policy.redact_sensitive_exports:
        payload = redact(payload)
    if args.output:
        from .safe_io import safe_write_text
        try:
            validate_output(args.output, paths, protected_root=app_data_dir())
            safe_write_text(args.output, json.dumps(payload, indent=2))
        except (OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 4
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"Scanned {summary.scanned_count} file(s); suspicious={summary.suspicious_count}; "
            f"cancelled={summary.cancelled}; duration={summary.duration_seconds:.2f}s"
        )
    log_operation(
        "scan_completed",
        level="warning" if summary.cancelled else "info",
        details={
            "scanned_count": summary.scanned_count,
            "suspicious_count": summary.suspicious_count,
            "cancelled": summary.cancelled,
            "duration_seconds": summary.duration_seconds,
        },
    )
    return 6 if summary.cancelled else 0


def _safe_stamp() -> str:
    return utc_now_iso().replace(":", "-").replace("+00:00", "Z")


def _health_score(args: argparse.Namespace, policy) -> int:
    from .health.service import HealthService
    from .health.storage import HealthHistoryStorage
    from .posture.storage import PostureStorage
    from .workspace import WorkspaceStore

    root = app_data_dir()
    workspace = WorkspaceStore(root / "workspace.json")
    service = HealthService(
        HealthHistoryStorage(root / "health"),
        PostureStorage(root / "posture"),
        workspace,
    )
    readiness = endpoint_status(policy)
    result = service.reconcile(
        source="cli:health-score",
        endpoint_readiness=readiness,
    )
    assessment = result.assessment
    log_operation(
        "health_score_assessed",
        level=(
            "warning"
            if assessment.overall_score is None
            or assessment.overall_score < 60
            else "info"
        ),
        details={
            "assessment_id": assessment.assessment_id,
            "score": assessment.overall_score,
            "confidence": assessment.confidence_level,
            "confidence_percent": assessment.confidence_percent,
            "persisted": result.persisted,
        },
    )
    if args.json:
        print(json.dumps(assessment.to_dict(), indent=2))
    else:
        score = (
            "Not enough data"
            if assessment.overall_score is None
            else f"{assessment.overall_score}/100 ({assessment.health_label})"
        )
        print(f"IronShield personal security score: {score}")
        print(
            f"Confidence: {assessment.confidence_level} "
            f"({assessment.confidence_percent:.0f}% coverage)"
        )
        print(f"Trend: {assessment.trend_direction}")
        print(f"Last refresh: {assessment.generated_at}")
    return 0


def _posture(args: argparse.Namespace) -> int:
    from .posture.monitors import MachineContextCollector, default_monitors
    from .posture.service import PostureService
    from .posture.storage import PostureIntegrityError, PostureStorage, PostureStorageError
    from .posture.windows_sources import PowerShellJsonSource, RegistryValueSource

    storage = PostureStorage(app_data_dir() / "posture")
    if args.posture_command == "history":
        try:
            audit_integrity = storage.validate_audit_chain()
            snapshot_integrity = storage.validate_snapshot_index()
            snapshots = storage.list_snapshots(newest_first=True)
        except (PostureStorageError, ValueError) as exc:
            print(f"Posture history failed integrity validation: {exc}", file=sys.stderr)
            return 7
        payload = {
            "schema": "ironshield.posture.history.v1",
            "generated_at": utc_now_iso(),
            "audit_integrity": {
                "valid": audit_integrity.valid,
                "record_count": audit_integrity.record_count,
                "tail_hash": audit_integrity.tail_hash,
                "error": audit_integrity.error,
            },
            "snapshot_integrity": {
                "valid": snapshot_integrity.valid,
                "record_count": snapshot_integrity.record_count,
                "tail_hash": snapshot_integrity.tail_hash,
                "error": snapshot_integrity.error,
            },
            "snapshots": [
                {
                    "snapshot_id": snapshot.snapshot_id,
                    "collected_at": snapshot.collected_at,
                    "score": snapshot.score,
                    "coverage_percent": snapshot.coverage_percent,
                    "complete": snapshot.complete,
                    "cancelled": snapshot.cancelled,
                    "machine_name": snapshot.machine.machine_name,
                    "windows": f"{snapshot.machine.windows_caption} {snapshot.machine.windows_build}".strip(),
                    "boot_id": snapshot.machine.boot_id,
                }
                for snapshot in snapshots
            ],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Posture snapshots: {len(snapshots)}; "
                f"snapshot index: {'valid' if snapshot_integrity.valid else 'INVALID'}; "
                f"audit chain: {'valid' if audit_integrity.valid else 'INVALID'} "
                f"({audit_integrity.record_count} records)"
            )
            for item in payload["snapshots"]:
                print(f"{item['collected_at']}  score={item['score']}  coverage={item['coverage_percent']}%  {item['snapshot_id']}")
        return 0 if audit_integrity.valid and snapshot_integrity.valid else 7
    if args.posture_command == "compare":
        try:
            changes = storage.compare_snapshots(args.older, args.newer)
        except (KeyError, PostureIntegrityError, ValueError) as exc:
            print(f"Posture comparison failed: {exc}", file=sys.stderr)
            return 7
        payload = {
            "schema": "ironshield.posture.comparison.v1",
            "generated_at": utc_now_iso(),
            "older_snapshot_id": args.older,
            "newer_snapshot_id": args.newer,
            "changes": [change.to_dict() for change in changes],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Posture comparison: {len(changes)} change(s)")
            for change in changes:
                print(f"{change.severity.value:13} {change.direction.value:20} {change.component}: {change.name}")
        return 0
    if args.posture_command == "collect":
        powershell = PowerShellJsonSource()
        registry = RegistryValueSource()
        service = PostureService(
            default_monitors(),
            storage,
            MachineContextCollector(powershell),
            powershell_source=powershell,
            registry_source=registry,
        )
        cancel = threading.Event()
        timer = threading.Timer(max(1.0, float(args.timeout)), cancel.set)
        timer.daemon = True
        timer.start()
        try:
            result = service.collect(cancel)
        except Exception as exc:
            log_operation("posture_collection_failed", level="error", details={"error": str(exc)})
            print(f"Posture collection failed: {exc}", file=sys.stderr)
            return 8
        finally:
            timer.cancel()
        payload = {
            "schema": "ironshield.posture.collection.v1",
            "snapshot": result.snapshot.to_dict(),
            "changes": [change.to_dict() for change in result.changes],
            "collection_warnings": list(result.collection_warnings),
            "audit_entries": [entry.to_dict() for entry in result.audit_entries],
            "complete": result.complete,
            "cancelled": result.cancelled,
        }
        log_operation(
            "posture_snapshot_collected",
            level="warning" if result.collection_warnings else "info",
            details={
                "snapshot_id": result.snapshot.snapshot_id,
                "score": result.snapshot.score,
                "coverage_percent": result.snapshot.coverage_percent,
                "change_count": len(result.changes),
                "warning_count": len(result.collection_warnings),
            },
        )
        try:
            from .health.service import HealthService
            from .health.storage import HealthHistoryStorage
            from .workspace import WorkspaceStore

            root = app_data_dir()
            health_result = HealthService(
                HealthHistoryStorage(root / "health"),
                storage,
                WorkspaceStore(root / "workspace.json"),
            ).reconcile(source="cli:posture-collection")
            log_operation(
                "health_score_reconciled",
                details={
                    "assessment_id": health_result.assessment.assessment_id,
                    "persisted": health_result.persisted,
                },
            )
        except Exception as exc:
            log_operation(
                "health_score_reconciliation_failed",
                level="warning",
                details={"trigger": "posture-collection", "error": str(exc)},
            )
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Posture snapshot {result.snapshot.snapshot_id}: score={result.snapshot.score}, "
                f"coverage={result.snapshot.coverage_percent:.1f}%, changes={len(result.changes)}, "
                f"warnings={len(result.collection_warnings)}"
            )
        if result.cancelled:
            return 9
        if not result.complete:
            return 10
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
