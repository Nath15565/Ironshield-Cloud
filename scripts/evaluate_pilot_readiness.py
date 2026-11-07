from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PilotCriteria:
    minimum_clean_files: int = 10_000
    maximum_medium_false_positive_rate: float = 0.005
    minimum_pilot_days: int = 30
    minimum_endpoints: int = 5
    minimum_health_success_rate: float = 0.98


def evaluate(clean_report: dict[str, Any], pilot: dict[str, Any], criteria: PilotCriteria | None = None) -> list[str]:
    criteria = criteria or PilotCriteria()
    blockers: list[str] = []
    evaluated = int(clean_report.get("total_count", clean_report.get("scanned_count", 0)))
    flagged = list(clean_report.get("flagged", []))
    high = sum(1 for item in flagged if int(item.get("risk_score", 0)) >= 60)
    medium = sum(1 for item in flagged if 25 <= int(item.get("risk_score", 0)) < 60)
    medium_rate = medium / evaluated if evaluated else 1.0
    if evaluated < criteria.minimum_clean_files:
        blockers.append(f"Clean corpus has {evaluated} files; at least {criteria.minimum_clean_files} are required.")
    if high:
        blockers.append(f"Clean corpus contains {high} High/Critical false positive(s); zero are allowed.")
    if medium_rate >= criteria.maximum_medium_false_positive_rate:
        blockers.append(
            f"Medium false-positive rate is {medium_rate:.3%}; it must be below {criteria.maximum_medium_false_positive_rate:.3%}."
        )
    if int(pilot.get("pilot_days", 0)) < criteria.minimum_pilot_days:
        blockers.append(f"Pilot duration is below {criteria.minimum_pilot_days} days.")
    if int(pilot.get("enrolled_endpoints", 0)) < criteria.minimum_endpoints:
        blockers.append(f"Pilot has fewer than {criteria.minimum_endpoints} enrolled endpoints.")
    attempts = int(pilot.get("scheduled_health_checks", 0))
    successes = int(pilot.get("successful_health_checks", 0))
    health_rate = successes / attempts if attempts else 0.0
    if health_rate < criteria.minimum_health_success_rate:
        blockers.append(f"Scheduled health success rate is {health_rate:.3%}; at least {criteria.minimum_health_success_rate:.3%} is required.")
    for key, label in (
        ("defender_state_changes", "Defender state changes"),
        ("data_loss_events", "Data-loss events"),
        ("repeat_crashes", "Repeat crashes"),
        ("unresolved_high_critical_false_positives", "Unresolved High/Critical false positives"),
        ("standard_user_policy_bypass_count", "Standard-user policy bypasses"),
    ):
        if int(pilot.get(key, 0)):
            blockers.append(f"{label} must be zero.")
    for prefix, label in (("remote_upgrade", "Remote upgrade"), ("rollback", "Rollback")):
        attempts = int(pilot.get(f"{prefix}_attempts", 0))
        successes = int(pilot.get(f"{prefix}_successes", 0))
        if attempts < int(pilot.get("enrolled_endpoints", 0)) or successes != attempts:
            blockers.append(f"{label} must be attempted and successful on every enrolled endpoint.")
    return blockers


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate objective IronShield workplace-pilot graduation gates.")
    parser.add_argument("clean_report", type=Path)
    parser.add_argument("pilot_metrics", type=Path)
    args = parser.parse_args()
    try:
        clean = json.loads(args.clean_report.read_text(encoding="utf-8-sig"))
        pilot = json.loads(args.pilot_metrics.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}")
        return 1
    blockers = evaluate(clean, pilot)
    if blockers:
        print("Pilot is not ready to graduate:")
        for blocker in blockers:
            print(f"- {blocker}")
        return 1
    print("Pilot graduation gates passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
