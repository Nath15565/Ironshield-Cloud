from __future__ import annotations

import threading
import os
from pathlib import Path
from typing import Callable

from .models import ScanFinding
from .paths import app_data_dir, reports_dir
from .scanner import MalwareRiskScanner, ScanCancelled
from .file_safety import regular_path

WatchCallback = Callable[[ScanFinding], None]
StatusCallback = Callable[[str], None]


class FolderWatcher:
    def __init__(
        self,
        scanner: MalwareRiskScanner,
        on_finding: WatchCallback,
        on_status: StatusCallback | None = None,
        interval_seconds: float = 4.0,
        ignored_roots: list[Path] | None = None,
    ) -> None:
        self.scanner = scanner
        self.on_finding = on_finding
        self.on_status = on_status
        self.interval_seconds = interval_seconds
        self.ignored_roots = [path.resolve() for path in (ignored_roots or [app_data_dir(), reports_dir()])]
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._snapshot: dict[str, tuple[int, int, int]] = {}
        self.path: Path | None = None

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self, path: Path) -> None:
        if self.running:
            self.stop()
        if self.running:
            raise RuntimeError("The previous watcher is still stopping. Wait before starting another.")
        self.path = regular_path(path, directory=True)
        if not self.scanner.policy.permits_scan_path(self.path):
            raise ValueError("Managed policy does not permit watching this folder.")
        self._stop = threading.Event()
        self._snapshot = self._take_snapshot(self.path)
        self._thread = threading.Thread(target=self._run, name="IronShieldFolderWatcher", daemon=True)
        self._thread.start()
        self._emit_status(f"Watching {self.path}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
        self._emit_status("Watcher stopping" if self.running else "Watcher stopped")

    def _run(self) -> None:
        assert self.path is not None
        while not self._stop.wait(self.interval_seconds):
            current = self._take_snapshot(self.path)
            changed = [
                Path(path)
                for path, fingerprint in current.items()
                if self._snapshot.get(path) != fingerprint
            ]
            self._snapshot = current
            for path in changed:
                if self._stop.is_set():
                    return
                try:
                    finding = self.scanner.scan_file(path, cancel_event=self._stop)
                except ScanCancelled:
                    return
                except OSError as exc:
                    self._emit_status(f"Watcher skipped {path}: {exc}")
                    continue
                if self._stop.is_set():
                    return
                self.on_finding(finding)

    def _take_snapshot(self, path: Path) -> dict[str, tuple[int, int, int]]:
        snapshot: dict[str, tuple[int, int, int]] = {}
        try:
            regular_path(path, directory=True)
            if not self.scanner.policy.permits_scan_path(path):
                raise ValueError("Managed policy no longer permits this watcher root.")
            def walk_error(exc):
                self._emit_status(f"Watcher coverage limited: {exc}")
            for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
                if self._stop.is_set():
                    break
                dirs[:] = [name for name in dirs if self._permitted(Path(root) / name, directory=True)]
                for name in files:
                    candidate = Path(root) / name
                    if not self._permitted(candidate):
                        continue
                    try:
                        stat = candidate.stat()
                        snapshot[str(candidate)] = (stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
                    except OSError:
                        continue
        except (OSError, ValueError) as exc:
            self._emit_status(f"Watcher cannot read {path}: {exc}")
        return snapshot

    def _permitted(self, path, directory=False):
        try:
            regular_path(path, directory=directory)
            return not self._is_ignored(path) and self.scanner.policy.permits_scan_path(path)
        except (OSError, ValueError):
            return False

    def _emit_status(self, message: str) -> None:
        if self.on_status:
            self.on_status(message)

    def _is_ignored(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except OSError:
            return False
        return any(resolved == root or root in resolved.parents for root in self.ignored_roots)
