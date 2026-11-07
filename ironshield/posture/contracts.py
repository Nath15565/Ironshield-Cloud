from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .models import MachineContext, MonitorResult


class CancellationSignal(Protocol):
    def is_set(self) -> bool: ...


class PostureSource(Protocol):
    def query(self, query_id: str, cancel_event: CancellationSignal | None = None): ...


@dataclass(frozen=True)
class CollectionContext:
    collected_at: str
    machine: MachineContext
    powershell: PostureSource | None = None
    registry: PostureSource | None = None


@dataclass(frozen=True)
class PostureSettingDefinition:
    """A monitor-owned control contract used to preserve coverage gaps."""

    setting_id: str
    component: str
    name: str


class PostureMonitor(Protocol):
    monitor_id: str
    setting_definitions: tuple[PostureSettingDefinition, ...]

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult: ...


class PostureCollectionCancelled(RuntimeError):
    pass
