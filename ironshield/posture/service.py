from __future__ import annotations

import inspect
import threading
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from .comparison import compare_with_last_known, settings_requiring_last_known, snapshot_known_settings
from .contracts import CollectionContext, PostureCollectionCancelled, PostureSettingDefinition
from .models import (
    MonitorResult,
    PostureAuditEntry,
    PostureCollectionResult,
    PostureSetting,
    PostureSnapshot,
    ProviderCoverage,
    SettingState,
)
from .scoring import calculate_posture_score
from .storage import PostureStorage


class CancellationSignal(Protocol):
    def is_set(self) -> bool: ...

    def wait(self, timeout: float | None = None) -> bool: ...


ProgressCallback = Callable[[str, int, int], None]
ResultCallback = Callable[[object], None]


class PostureCollectionError(RuntimeError):
    """Raised when collection cannot produce even a partial snapshot."""


class PostureService:
    """Coordinates independent read-only monitors into immutable snapshots.

    Monitor failures are isolated and represented deterministically in the
    returned result. A partial snapshot is still persisted so coverage gaps are
    auditable rather than silently discarded.
    """

    def __init__(
        self,
        monitors: Iterable[object],
        storage: PostureStorage,
        machine_context_provider: Callable[..., object],
        *,
        powershell_source: object | None = None,
        registry_source: object | None = None,
        clock: Callable[[], datetime | str] | None = None,
        snapshot_factory: Callable[..., object] | None = None,
        result_factory: Callable[..., object] | None = None,
        audit_entry_factory: Callable[..., object] | None = None,
        compare: Callable[[object, object], Sequence[object]] | None = None,
        score_calculator: Callable[[Sequence[object]], object] | None = None,
    ) -> None:
        self.monitors = tuple(sorted(monitors, key=_monitor_key))
        self.storage = storage
        self.machine_context_provider = machine_context_provider
        self.powershell_source = powershell_source if powershell_source is not None else _UnavailableSource("PowerShell source was not configured.")
        self.registry_source = registry_source if registry_source is not None else _UnavailableSource("Registry source was not configured.")
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.snapshot_factory = snapshot_factory
        self.result_factory = result_factory
        self.audit_entry_factory = audit_entry_factory
        self.compare = compare
        self.score_calculator = score_calculator
        self._collection_lock = threading.Lock()

    def collect(
        self,
        cancel_event: CancellationSignal | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> object:
        """Collect one snapshot; overlapping calls are serialized."""

        with self._collection_lock:
            return self._collect_locked(cancel_event, progress_callback)

    collect_once = collect

    def run_loop(
        self,
        interval_seconds: float,
        stop_event: CancellationSignal,
        *,
        on_result: ResultCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        collect_immediately: bool = True,
    ) -> None:
        """Low-frequency loop primitive; callers choose the owning thread.

        It intentionally uses ``Event.wait`` rather than uninterruptible sleep.
        The same event is supplied to monitors for cooperative cancellation.
        """

        interval = float(interval_seconds)
        if interval <= 0:
            raise ValueError("Posture collection interval must be positive.")
        if not collect_immediately and stop_event.wait(interval):
            return
        while not stop_event.is_set():
            result = self.collect(stop_event, progress_callback)
            if on_result is not None:
                on_result(result)
            if stop_event.wait(interval):
                return

    def _collect_locked(
        self,
        cancel_event: CancellationSignal | None,
        progress_callback: ProgressCallback | None,
    ) -> object:
        collected_at = _utc_text(self.clock())
        if _cancelled(cancel_event):
            return self._make_result(
                None,
                (),
                (),
                cancelled=True,
                complete=False,
                errors=("Collection cancelled.",),
            )

        try:
            machine = _invoke_provider(
                self.machine_context_provider,
                cancel_event,
                self.powershell_source,
                self.registry_source,
            )
        except Exception as exc:  # Provider boundary; partial failure is explicit.
            return self._make_result(
                None,
                (),
                (),
                cancelled=False,
                complete=False,
                errors=(f"machine_context: {type(exc).__name__}: {exc}",),
            )

        context = CollectionContext(
            collected_at=collected_at,
            machine=machine,  # type: ignore[arg-type]
            powershell=self.powershell_source,  # type: ignore[arg-type]
            registry=self.registry_source,  # type: ignore[arg-type]
        )
        settings: list[object] = []
        coverage: list[object] = []
        errors: list[str] = []
        cancelled = False
        total = len(self.monitors)
        for index, monitor in enumerate(self.monitors, start=1):
            monitor_name = _monitor_key(monitor)
            if _cancelled(cancel_event):
                cancelled = True
                break
            if progress_callback is not None:
                progress_callback(monitor_name, index - 1, total)
            try:
                result = _invoke_monitor(monitor, context, cancel_event)
            except PostureCollectionCancelled as exc:
                cancelled = True
                errors.append(f"{monitor_name}: collection cancelled: {exc}")
                coverage.append(ProviderCoverage(monitor_name, "Cancelled", str(exc), collected_at=collected_at))
                break
            except Exception as exc:  # Monitor boundary; continue collecting peers.
                errors.append(f"{monitor_name}: {type(exc).__name__}: {exc}")
                failed_coverage = _make_provider_coverage(
                    monitor_name,
                    "Failed",
                    f"{type(exc).__name__}: {exc}",
                    collected_at,
                )
                if failed_coverage is not None:
                    coverage.append(failed_coverage)
                continue
            settings.extend(_sequence_field(result, "settings"))
            result_coverage = _sequence_field(result, "provider_statuses", "provider_coverage", "coverage", "providers")
            coverage.extend(result_coverage)
            result_errors = _sequence_field(result, "errors", "warnings")
            errors.extend(f"{monitor_name}: {str(value)}" for value in result_errors if str(value))
            if bool(_field(result, "cancelled", default=False)):
                cancelled = True
                break
            if _field(result, "complete", default=True) is False and not result_errors:
                errors.append(f"{monitor_name}: collection was incomplete.")
            coverage_status = str(_field(_field(result, "coverage", default=None), "status", default=""))
            if coverage_status and coverage_status.casefold() not in {"collected", "success", "complete", "completed"}:
                coverage_detail = str(_field(_field(result, "coverage", default=None), "detail", default="")).strip()
                warning = f"{monitor_name}: {coverage_status}"
                if coverage_detail:
                    warning += f": {coverage_detail}"
                if warning not in errors:
                    errors.append(warning)
                if coverage_status.casefold() == "cancelled":
                    cancelled = True
                    break

        if progress_callback is not None:
            progress_callback("Complete" if not cancelled else "Cancelled", len(self.monitors), total)

        if cancelled and not any("cancel" in value.casefold() for value in errors):
            errors.append("Collection cancelled; the persisted snapshot is partial.")

        # A monitor owns its expected control definitions. If it fails,
        # cancels, or returns an incomplete shape, persist explicit per-control
        # coverage gaps instead of silently omitting settings from history.
        observed_setting_ids = {_setting_key(setting) for setting in settings}
        coverage_by_monitor = {_coverage_key(item): item for item in coverage}
        for monitor in self.monitors:
            monitor_name = _monitor_key(monitor)
            monitor_coverage = coverage_by_monitor.get(monitor_name)
            if monitor_coverage is None:
                status = "Cancelled" if cancelled else "Unavailable"
                detail = (
                    "Collection was cancelled before this monitor completed."
                    if cancelled
                    else "The monitor did not return provider coverage."
                )
                monitor_coverage = ProviderCoverage(
                    monitor_name,
                    status,
                    detail,
                    collected_at=collected_at,
                )
                coverage.append(monitor_coverage)
                coverage_by_monitor[monitor_name] = monitor_coverage
            status = str(_field(monitor_coverage, "status", default="Unavailable"))
            detail = str(_field(monitor_coverage, "detail", default="")).strip()
            for definition in _setting_definitions(monitor):
                if definition.setting_id.casefold() in observed_setting_ids:
                    continue
                settings.append(
                    PostureSetting.create(
                        definition.setting_id,
                        definition.component,
                        definition.name,
                        SettingState.UNAVAILABLE,
                        None,
                        f"monitor:{monitor_name}",
                        explanation=detail or f"{monitor_name} did not return this setting.",
                        monitor_id=monitor_name,
                        metadata={"source_status": status, "coverage_gap": True},
                    )
                )
                observed_setting_ids.add(definition.setting_id.casefold())

        ordered_settings = sorted(settings, key=_setting_key)
        ordered_coverage = sorted(coverage, key=_coverage_key)
        score_values = _calculate_score(tuple(ordered_settings), self.score_calculator)
        complete = not cancelled and not errors
        snapshot = self._make_snapshot(
            collected_at=collected_at,
            machine=machine,
            settings=tuple(ordered_settings),
            provider_coverage=tuple(ordered_coverage),
            complete=complete,
            cancelled=cancelled,
            **score_values,
        )

        changes: tuple[object, ...] = ()
        audit_entries: list[object] = []
        # Baseline read, comparison, snapshot publication, and audit append are
        # one cross-process transaction. A recovery journal makes the commit
        # idempotent if I/O fails between the index and audit ledger writes.
        with self.storage.transaction():
            index_entries = self.storage.list_snapshot_entries(newest_first=True)
            previous = self.storage.load_snapshot_entry(index_entries[0]) if index_entries else None
            if previous is not None:
                if self.compare is None:
                    selected_history: list[object] = []
                    required = settings_requiring_last_known(previous, snapshot)  # type: ignore[arg-type]
                    for index_entry in index_entries[1:]:
                        if not required:
                            break
                        candidate = self.storage.load_snapshot_entry(index_entry)
                        found = snapshot_known_settings(candidate, required)  # type: ignore[arg-type]
                        if found:
                            selected_history.append(candidate)
                            required.difference_update(found)
                    history = tuple(reversed(selected_history)) + (previous,)
                    changes = tuple(compare_with_last_known(history, snapshot))
                else:
                    changes = tuple(self.compare(previous, snapshot))
                history_by_id = {
                    _identifier(item, "snapshot_id", "id"): item
                    for item in ((*selected_history, previous) if self.compare is None else (previous,))
                }
                for change in changes:
                    before = history_by_id.get(
                        _identifier(change, "snapshot_before_id", "previous_snapshot_id"),
                        previous,
                    )
                    audit_entries.append(self._make_audit_entry(change, before, snapshot, collected_at))
            self.storage.commit_collection(snapshot, tuple(audit_entries))
        return self._make_result(
            snapshot,
            changes,
            tuple(audit_entries),
            cancelled=cancelled,
            complete=complete,
            errors=tuple(errors),
        )

    def _make_snapshot(self, **values: object) -> object:
        if self.snapshot_factory is not None:
            return _call_factory(self.snapshot_factory, values)
        return PostureSnapshot.create(
            machine=values["machine"],  # type: ignore[arg-type]
            settings=values["settings"],  # type: ignore[arg-type]
            provider_statuses=values["provider_coverage"],  # type: ignore[arg-type]
            score=int(values["score"]),
            coverage_percent=float(values["coverage_percent"]),
            known_weight=float(values["known_weight"]),
            applicable_weight=float(values["applicable_weight"]),
            deductions=values["deductions"],  # type: ignore[arg-type]
            collected_at=str(values["collected_at"]),
            complete=bool(values.get("complete", True)),
            cancelled=bool(values.get("cancelled", False)),
        )

    def _make_result(
        self,
        snapshot: object | None,
        changes: Sequence[object],
        audit_entries: Sequence[object],
        *,
        cancelled: bool,
        complete: bool,
        errors: Sequence[str],
    ) -> object:
        values = {
            "snapshot": snapshot,
            "changes": tuple(changes),
            "audit_entries": tuple(audit_entries),
            "collection_warnings": tuple(errors),
            "cancelled": cancelled,
            "complete": complete,
            "errors": tuple(errors),
        }
        if self.result_factory is not None:
            return _call_factory(self.result_factory, values)
        if snapshot is None:
            message = errors[0] if errors else "Posture collection did not produce a snapshot."
            if cancelled:
                raise PostureCollectionCancelled(message)
            raise PostureCollectionError(message)
        return PostureCollectionResult(
            snapshot=snapshot,  # type: ignore[arg-type]
            changes=tuple(changes),  # type: ignore[arg-type]
            audit_entries=tuple(audit_entries),  # type: ignore[arg-type]
            collection_warnings=tuple(errors),
            complete=complete,
            cancelled=cancelled,
        )

    def _make_audit_entry(
        self,
        change: object,
        previous: object,
        current: object,
        collected_at: str,
    ) -> object:
        if self.audit_entry_factory is None and hasattr(change, "change_id"):
            return PostureAuditEntry.from_change(change)  # type: ignore[arg-type]
        previous_id = _identifier(previous, "snapshot_id", "id")
        current_id = _identifier(current, "snapshot_id", "id")
        change_id = _identifier(change, "change_id", "id")
        values = {
            "audit_id": _stable_text_id("posture-audit", previous_id, current_id, change_id or _setting_key(change)),
            "entry_id": _stable_text_id("posture-audit", previous_id, current_id, change_id or _setting_key(change)),
            "timestamp": collected_at,
            "recorded_at": collected_at,
            "detected_at": _field(change, "detected_at", "timestamp", default=collected_at),
            "previous_snapshot_id": previous_id,
            "old_snapshot_id": previous_id,
            "snapshot_id": current_id,
            "new_snapshot_id": current_id,
            "change": change,
            "change_id": change_id,
            "setting_key": _field(change, "setting_key", "key", default=_setting_key(change)),
            "component": _field(change, "component", default=""),
            "old_value": _field(change, "old_value", "previous_value"),
            "new_value": _field(change, "new_value", "current_value"),
            "severity": _field(change, "severity", default="Informational"),
            "direction": _field(change, "direction", "change_direction", default="Changed"),
            "source": _field(change, "source", "detection_source", default=""),
            "explanation": _field(change, "explanation", "reason", default=""),
            "recommended_action": _field(change, "recommended_action", "recommendation", default=""),
        }
        factory = self.audit_entry_factory
        if factory is None:
            return _jsonable_mapping(values)
        return _call_factory(factory, values)


# Compatibility alias for callers that prefer an orchestration-oriented name.
PostureMonitorService = PostureService


def _calculate_score(settings: Sequence[object], calculator: Callable[[Sequence[object]], object] | None) -> dict[str, object]:
    scorer = calculator or calculate_posture_score
    result = scorer(settings)
    if isinstance(result, Mapping):
        source = result
    elif is_dataclass(result):
        source = {
            name: getattr(result, name)
            for name in ("score", "coverage_percent", "known_weight", "applicable_weight", "deductions")
            if hasattr(result, name)
        }
    elif isinstance(result, tuple):
        names = ("score", "coverage_percent", "known_weight", "applicable_weight", "deductions")
        source = dict(zip(names, result))
    else:
        source = {
            name: getattr(result, name)
            for name in ("score", "coverage_percent", "known_weight", "applicable_weight", "deductions")
            if hasattr(result, name)
        }
        if not source and isinstance(result, (int, float)):
            source = {"score": int(result)}
    return {
        "score": int(source.get("score", 0)),
        "coverage_percent": float(source.get("coverage_percent", source.get("coverage", 0.0))),
        "known_weight": float(source.get("known_weight", 0)),
        "applicable_weight": float(source.get("applicable_weight", 0)),
        "deductions": tuple(source.get("deductions", ())),
    }


def _make_provider_coverage(name: str, status: str, detail: str, collected_at: str) -> object | None:
    return ProviderCoverage(monitor_id=name, status=status, detail=detail, collected_at=collected_at)


def _invoke_provider(
    provider: Callable[..., object],
    cancel_event: CancellationSignal | None,
    powershell_source: object,
    registry_source: object,
) -> object:
    try:
        signature = inspect.signature(provider)
    except (TypeError, ValueError):
        return provider()
    kwargs: dict[str, object] = {}
    for name in signature.parameters:
        normalized = name.casefold()
        if normalized in {"cancel_event", "cancellation", "cancellation_event", "stop_event"}:
            kwargs[name] = cancel_event
        elif normalized in {"powershell", "powershell_source"}:
            kwargs[name] = powershell_source
        elif normalized in {"registry", "registry_source"}:
            kwargs[name] = registry_source
    if kwargs:
        return provider(**kwargs)
    parameters = [value for value in signature.parameters.values() if value.default is inspect.Parameter.empty]
    return provider(cancel_event) if parameters else provider()


def _invoke_monitor(monitor: object, context: object, cancel_event: CancellationSignal | None) -> object:
    collect = getattr(monitor, "collect", None)
    if not callable(collect):
        raise TypeError(f"{type(monitor).__name__} does not expose collect().")
    try:
        signature = inspect.signature(collect)
    except (TypeError, ValueError):
        return collect(context, cancel_event)
    parameters = [
        value
        for value in signature.parameters.values()
        if value.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD}
    ]
    if len(parameters) >= 2:
        return collect(context, cancel_event)
    return collect(context) if parameters else collect()


def _call_factory(factory: Callable[..., object], values: Mapping[str, object]) -> object:
    try:
        signature = inspect.signature(factory)
    except (TypeError, ValueError):
        return factory(**dict(values))
    accepts_kwargs = any(value.kind is inspect.Parameter.VAR_KEYWORD for value in signature.parameters.values())
    kwargs = dict(values) if accepts_kwargs else {key: value for key, value in values.items() if key in signature.parameters}
    return factory(**kwargs)


def _field(value: object, *names: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        for name in names:
            if name in value:
                return value[name]
        return default
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return default


def _sequence_field(value: object, *names: str) -> list[object]:
    selected = _field(value, *names, default=())
    if selected is None:
        return []
    if isinstance(selected, (str, bytes)):
        return [selected]
    try:
        return list(selected)
    except TypeError:
        return [selected]


def _monitor_key(monitor: object) -> str:
    return str(_field(monitor, "monitor_id", "id", "name", default=type(monitor).__name__)).strip().casefold()


def _setting_key(setting: object) -> str:
    return str(_field(setting, "setting_id", "key", "setting_key", "id", default="")).strip().casefold()


def _coverage_key(coverage: object) -> str:
    return str(_field(coverage, "provider", "name", "monitor_id", default="")).strip().casefold()


def _setting_definitions(monitor: object) -> tuple[PostureSettingDefinition, ...]:
    values = _field(monitor, "setting_definitions", "expected_settings", default=())
    definitions: list[PostureSettingDefinition] = []
    for value in values or ():
        if isinstance(value, PostureSettingDefinition):
            definitions.append(value)
        elif isinstance(value, Mapping):
            setting_id = str(value.get("setting_id", value.get("id", ""))).strip()
            if setting_id:
                definitions.append(
                    PostureSettingDefinition(
                        setting_id,
                        str(value.get("component", "")),
                        str(value.get("name", setting_id)),
                    )
                )
        elif isinstance(value, (tuple, list)) and len(value) >= 3:
            definitions.append(PostureSettingDefinition(str(value[0]), str(value[1]), str(value[2])))
    return tuple(definitions)


class _UnavailableSource:
    def __init__(self, detail: str) -> None:
        self.detail = detail

    def query(self, query_id: str, cancel_event: CancellationSignal | None = None):
        from .windows_sources import SourceResult, SourceStatus

        status = SourceStatus.CANCELLED if _cancelled(cancel_event) else SourceStatus.UNAVAILABLE
        return SourceResult(str(query_id), status, detail=self.detail)


def _identifier(value: object, *names: str) -> str:
    return str(_field(value, *names, default="") or "").strip()


def _stable_text_id(*parts: object) -> str:
    import hashlib

    payload = "\x1f".join(str(part or "").strip().casefold() for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _utc_text(value: datetime | str) -> str:
    if isinstance(value, datetime):
        parsed = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return text
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _cancelled(signal: CancellationSignal | None) -> bool:
    return bool(signal is not None and signal.is_set())


def _jsonable_mapping(value: Mapping[str, object]) -> dict[str, object]:
    normalized: dict[str, object] = {}
    for key, item in value.items():
        if isinstance(item, Enum):
            normalized[key] = item.value
        elif isinstance(item, Mapping):
            normalized[key] = _jsonable_mapping(item)
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            normalized[key] = item.to_dict()
        elif is_dataclass(item):
            normalized[key] = asdict(item)
        elif isinstance(item, tuple):
            normalized[key] = list(item)
        else:
            normalized[key] = item
    return normalized
