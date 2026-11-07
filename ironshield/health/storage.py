from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Iterable

from .models import HealthAssessment, HealthTrendPoint


@dataclass(frozen=True)
class HealthHistoryRecovery:
    recovered: bool
    valid_records: int
    corrupt_path: Path | None = None


class HealthHistoryStorage:
    """Append-only local health history with crash-tail recovery and dedup."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.path = self.root / "assessments.jsonl"
        self._lock = threading.RLock()
        self.last_recovery = HealthHistoryRecovery(False, 0, None)

    def append(self, assessment: HealthAssessment) -> bool:
        return self._append(assessment, allow_same_source_state=False)

    def append_completed_check(self, assessment: HealthAssessment) -> bool:
        """Persist a user-completed check even when its observed state is unchanged.

        Normal dashboard reconciliation remains source-state deduplicated. A
        Guided Check is a deliberate observation session, so its final,
        immutable assessment must remain addressable by that session. Repeating
        the exact same assessment is still idempotent.
        """

        return self._append(assessment, allow_same_source_state=True)

    def _append(
        self,
        assessment: HealthAssessment,
        *,
        allow_same_source_state: bool,
    ) -> bool:
        with self._lock:
            records = self._read_and_recover()
            if records:
                if records[-1].assessment_id == assessment.assessment_id:
                    return False
                if (
                    not allow_same_source_state
                    and records[-1].source_state_hash == assessment.source_state_hash
                ):
                    return False
            self.root.mkdir(parents=True, exist_ok=True)
            line = json.dumps(
                assessment.to_dict(),
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
            )
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return True

    def list_assessments(
        self,
        *,
        newest_first: bool = False,
    ) -> list[HealthAssessment]:
        with self._lock:
            records = self._read_and_recover()
        records.sort(key=lambda item: item.generated_at, reverse=newest_first)
        return records

    def latest(self) -> HealthAssessment | None:
        records = self.list_assessments(newest_first=True)
        return records[0] if records else None

    def get(self, assessment_id: str) -> HealthAssessment | None:
        target = str(assessment_id).strip()
        if not target:
            return None
        return next(
            (
                assessment
                for assessment in self.list_assessments(newest_first=True)
                if assessment.assessment_id == target
            ),
            None,
        )

    def daily_trend(
        self,
        *,
        days: int = 30,
        now: datetime | None = None,
        local_timezone: tzinfo | None = None,
    ) -> tuple[HealthTrendPoint, ...]:
        if days <= 0:
            return ()
        timezone_value = (
            local_timezone
            or datetime.now().astimezone().tzinfo
            or timezone.utc
        )
        observed_now = _aware(now or datetime.now(timezone.utc)).astimezone(
            timezone_value
        )
        cutoff = observed_now.date() - timedelta(days=days - 1)
        final_by_day: dict[str, HealthAssessment] = {}
        for assessment in self.list_assessments():
            parsed = _parse_datetime(assessment.generated_at)
            if parsed is None:
                continue
            local_date = parsed.astimezone(timezone_value).date()
            if local_date < cutoff or local_date > observed_now.date():
                continue
            key = local_date.isoformat()
            previous = final_by_day.get(key)
            if previous is None or assessment.generated_at >= previous.generated_at:
                final_by_day[key] = assessment
        return tuple(
            HealthTrendPoint(
                date=date,
                assessment_id=assessment.assessment_id,
                source=assessment.source,
                observed_at=assessment.observed_at,
                state=assessment.state,
                score=assessment.overall_score,
                score_contribution=float(assessment.overall_score or 0),
                confidence_percent=assessment.confidence_percent,
                confidence_level=assessment.confidence_level,
                explanation=assessment.explanation,
                recommended_action=assessment.recommended_action,
            )
            for date, assessment in sorted(final_by_day.items())
        )

    def _read_and_recover(self) -> list[HealthAssessment]:
        if not self.path.exists():
            self.last_recovery = HealthHistoryRecovery(False, 0, None)
            return []
        try:
            raw_lines = self.path.read_bytes().splitlines(keepends=True)
        except OSError:
            raise
        records: list[HealthAssessment] = []
        valid_bytes = bytearray()
        invalid_index: int | None = None
        for index, raw_line in enumerate(raw_lines):
            if not raw_line.strip():
                invalid_index = index
                break
            try:
                payload = json.loads(raw_line.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("Health history record must be an object.")
                assessment = HealthAssessment.from_dict(payload)
            except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
                invalid_index = index
                break
            records.append(assessment)
            valid_bytes.extend(raw_line)
            if not raw_line.endswith((b"\n", b"\r")):
                valid_bytes.extend(b"\n")
        if invalid_index is None:
            self.last_recovery = HealthHistoryRecovery(False, len(records), None)
            return records

        corrupt_bytes = b"".join(raw_lines[invalid_index:])
        corrupt_path = self._next_corrupt_path()
        self.root.mkdir(parents=True, exist_ok=True)
        corrupt_path.write_bytes(corrupt_bytes)
        temporary = self.path.with_suffix(".repair.tmp")
        temporary.write_bytes(bytes(valid_bytes))
        os.replace(temporary, self.path)
        self.last_recovery = HealthHistoryRecovery(
            True,
            len(records),
            corrupt_path,
        )
        return records

    def _next_corrupt_path(self) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        candidate = self.root / f"assessments.corrupt-{stamp}.jsonl"
        counter = 1
        while candidate.exists():
            candidate = self.root / (
                f"assessments.corrupt-{stamp}-{counter}.jsonl"
            )
            counter += 1
        return candidate


def final_assessments_per_day(
    assessments: Iterable[HealthAssessment],
) -> tuple[HealthAssessment, ...]:
    selected: dict[str, HealthAssessment] = {}
    for assessment in assessments:
        parsed = _parse_datetime(assessment.generated_at)
        if parsed is None:
            continue
        day = parsed.astimezone().date().isoformat()
        previous = selected.get(day)
        if previous is None or assessment.generated_at >= previous.generated_at:
            selected[day] = assessment
    return tuple(selected[key] for key in sorted(selected))


def _parse_datetime(value: str) -> datetime | None:
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _aware(parsed)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
