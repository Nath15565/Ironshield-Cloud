from __future__ import annotations

import threading
import tkinter as tk
from collections.abc import Callable
from tkinter import messagebox, ttk
from typing import Any

from .posture.models import ChangeDirection, PostureChange, PostureCollectionResult, PostureSnapshot, SettingState
from .posture.notifications import WindowsRegistryPostureSignal
from .operations import log_operation
from .posture.presentation import (
    PostureChangeFilter,
    PostureTimeRange,
    change_row,
    filter_changes,
    format_change_detail,
    format_posture_value,
)
from .posture.service import PostureService
from .posture.storage import PostureIntegrityError, PostureStorage, PostureStorageError


TIME_RANGE_LABELS = {
    "All": PostureTimeRange.ALL,
    "Today": PostureTimeRange.TODAY,
    "Last 24 Hours": PostureTimeRange.LAST_24_HOURS,
    "Last Week": PostureTimeRange.LAST_WEEK,
}

IMPORTANT_SETTINGS = (
    "defender.real_time_protection",
    "defender.cloud_protection",
    "defender.behavior_monitoring",
    "defender.tamper_protection",
    "defender.controlled_folder_access",
    "defender.security_intelligence",
    "device.memory_integrity",
    "device.lsa_protection",
    "device.virtualization_based_security",
    "device.secure_boot",
    "device.vulnerable_driver_blocklist",
    "device.os_volume_encryption",
    "system.uac",
    "firewall.domain",
    "firewall.private",
    "firewall.public",
    "system.exploit_protection",
    "system.smartscreen",
    "maintenance.windows_update",
    "maintenance.pending_restart",
)

SETTING_LABELS = {
    "defender.antivirus_enabled": ("Microsoft Defender", "Antivirus"),
    "defender.real_time_protection": ("Microsoft Defender", "Real-time protection"),
    "defender.cloud_protection": ("Microsoft Defender", "Cloud-delivered protection"),
    "defender.behavior_monitoring": ("Microsoft Defender", "Behavior monitoring"),
    "defender.tamper_protection": ("Microsoft Defender", "Tamper Protection"),
    "defender.controlled_folder_access": ("Microsoft Defender", "Controlled Folder Access"),
    "defender.security_intelligence": ("Microsoft Defender", "Security intelligence"),
    "defender.exclusions.paths": ("Microsoft Defender Exclusions", "Path exclusions"),
    "defender.exclusions.extensions": ("Microsoft Defender Exclusions", "Extension exclusions"),
    "defender.exclusions.processes": ("Microsoft Defender Exclusions", "Process exclusions"),
    "defender.scan_history": ("Microsoft Defender", "Scan history summary"),
    "device.memory_integrity": ("Core Isolation", "Memory Integrity (HVCI)"),
    "device.lsa_protection": ("Local Security Authority", "LSA Protection configuration"),
    "device.virtualization_based_security": ("Virtualization Based Security", "Virtualization Based Security"),
    "device.secure_boot": ("Secure Boot", "Secure Boot"),
    "device.vulnerable_driver_blocklist": ("Vulnerable Driver Blocklist", "Microsoft Vulnerable Driver Blocklist"),
    "device.os_volume_encryption": ("Device Encryption", "OS-volume encryption"),
    "system.uac": ("User Account Control", "User Account Control"),
    "firewall.domain": ("Windows Firewall", "Domain profile"),
    "firewall.private": ("Windows Firewall", "Private profile"),
    "firewall.public": ("Windows Firewall", "Public profile"),
    "system.exploit_protection": ("Windows Exploit Protection", "System mitigations"),
    "system.smartscreen": ("Microsoft Defender SmartScreen", "SmartScreen"),
    "system.fast_startup": ("Windows Startup", "Fast Startup"),
    "security_center.antivirus_providers": ("Windows Security Providers", "Installed antivirus providers"),
    "maintenance.windows_update": ("Windows Update", "Available updates"),
    "maintenance.pending_restart": ("Windows Update", "Pending restart"),
}


class PostureViews:
    """Tkinter presentation/controller for the read-only posture subsystem."""

    def __init__(
        self,
        app: Any,
        service: PostureService,
        storage: PostureStorage,
        project_result: Callable[..., None] | None = None,
        change_signal: WindowsRegistryPostureSignal | None = None,
        *,
        interval_ms: int = 15 * 60 * 1000,
        prepare_result: Callable[..., object] | None = None,
    ) -> None:
        self.app = app
        self.service = service
        self.storage = storage
        self.project_result = project_result
        self.prepare_result = prepare_result
        self.change_signal = change_signal or WindowsRegistryPostureSignal(
            status_callback=lambda message: log_operation(
                "posture_notification_status",
                details={"message": message},
            )
        )
        self.interval_ms = max(60_000, int(interval_ms))
        self.collecting = False
        self.cancel_event: threading.Event | None = None
        self.worker_thread: threading.Thread | None = None
        self.timer_id: str | None = None
        self.notification_timer_id: str | None = None
        self.closed = False
        self.history_refreshing = False
        self.history_refresh_pending = False
        self.history_worker: threading.Thread | None = None
        self.current_snapshot: PostureSnapshot | None = None
        self.current_changes: list[PostureChange] = []
        self.change_by_item: dict[str, PostureChange] = {}
        self.audit_by_change_id: dict[str, object] = {}
        self.snapshot_by_item: dict[str, tuple[int, PostureSnapshot]] = {}
        self.compare_change_by_item: dict[str, PostureChange] = {}
        self.selected_change: PostureChange | None = None

    def build(self) -> None:
        self.range_var = tk.StringVar(value="All")
        self.critical_only_var = tk.BooleanVar(value=False)
        self.component_var = tk.StringVar(value="All components")
        self.direction_var = tk.StringVar(value="All directions")

        self.score_var = tk.StringVar(value="--")
        self.coverage_var = tk.StringVar(value="--")
        self.snapshot_count_var = tk.StringVar(value="0")
        self.change_count_var = tk.StringVar(value="0")
        self.critical_count_var = tk.StringVar(value="0")
        self.last_collection_var = tk.StringVar(value="No posture snapshot has been collected yet.")

        self._build_dashboard()
        self._build_status()
        self._build_changes()
        self._build_timeline()
        self._build_snapshots()
        self._build_detail()
        self.refresh()

    def _frame(self, key: str) -> tk.Frame:
        return self.app._view_frame(key)

    def _build_dashboard(self) -> None:
        frame = self._frame("posture_dashboard")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)

        hero = self.app._card(frame, padx=22, pady=18)
        hero.grid(row=0, column=0, sticky="ew")
        hero.columnconfigure(0, weight=1)
        tk.Label(hero, text="Windows security posture", bg=self._color("panel"), fg=self._color("text"), font=("Segoe UI", 18, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(
            hero,
            text="Read-only monitoring. IronShield records what Windows reports and never changes protection settings.",
            bg=self._color("panel"),
            fg=self._color("muted"),
            font=("Segoe UI", 9),
            wraplength=760,
            justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.collect_button = self.app._button(hero, "Collect Snapshot", self.collect_now, variant="primary")
        self.collect_button.grid(row=0, column=1, rowspan=2, padx=(16, 0))

        summary = tk.Frame(frame, bg=self._color("bg"))
        summary.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        for index in range(5):
            summary.columnconfigure(index, weight=1)
        cards = (
            ("Posture score", self.score_var, "Known applicable controls", self._color("accent")),
            ("Coverage", self.coverage_var, "Observable weighted controls", self._color("low")),
            ("Snapshots", self.snapshot_count_var, "Immutable history", self._color("clean")),
            ("Changes", self.change_count_var, "Append-only audit entries", self._color("medium")),
            ("Critical", self.critical_count_var, "Critical changes recorded", self._color("critical")),
        )
        for index, (title, variable, subtitle, accent) in enumerate(cards):
            self.app._compact_metric_card(summary, title, variable, subtitle, accent).grid(
                row=0,
                column=index,
                sticky="ew",
                padx=(0 if index == 0 else 4, 0 if index == len(cards) - 1 else 4),
            )

        status = self.app._card(frame, padx=16, pady=12)
        status.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        tk.Label(status, textvariable=self.last_collection_var, bg=self._color("panel"), fg=self._color("muted"), font=("Segoe UI", 9), justify="left").pack(anchor="w")

        panel = self.app._card(frame, padx=14, pady=14)
        panel.grid(row=3, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)
        tk.Label(panel, text="Important controls", bg=self._color("panel"), fg=self._color("text"), font=("Segoe UI", 12, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.posture_important_tree = ttk.Treeview(panel, columns=("state", "component", "setting", "source"), show="headings", height=9)
        self._configure_tree(self.posture_important_tree, (("state", 105), ("component", 190), ("setting", 300), ("source", 320)))
        self.posture_important_tree.grid(row=1, column=0, sticky="nsew")

    def _build_status(self) -> None:
        frame = self._frame("posture_status")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        controls = self.app._card(frame, padx=16, pady=12)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        tk.Label(controls, text="Current collected state", bg=self._color("panel"), fg=self._color("text"), font=("Segoe UI", 12, "bold")).grid(row=0, column=0, sticky="w")
        self.app._button(controls, "Collect Snapshot", self.collect_now, variant="primary").grid(row=0, column=1, padx=(10, 0))
        panel = self.app._card(frame, padx=12, pady=12)
        panel.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.posture_status_tree = ttk.Treeview(panel, columns=("state", "component", "setting", "value", "source"), show="headings")
        self._configure_tree(self.posture_status_tree, (("state", 105), ("component", 180), ("setting", 250), ("value", 260), ("source", 260)))
        self.posture_status_tree.grid(row=0, column=0, sticky="nsew")

    def _build_changes(self) -> None:
        frame = self._frame("posture_changes")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        self._build_filter_bar(frame, "Configuration drift and positive improvements", row=0)
        panel = self.app._card(frame, padx=12, pady=12)
        panel.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.posture_changes_tree = ttk.Treeview(
            panel,
            columns=("time", "severity", "direction", "component", "setting", "old", "new"),
            show="headings",
        )
        self._configure_tree(self.posture_changes_tree, (("time", 145), ("severity", 90), ("direction", 125), ("component", 150), ("setting", 220), ("old", 150), ("new", 150)))
        self.posture_changes_tree.grid(row=0, column=0, sticky="nsew")
        self.posture_changes_tree.bind("<Double-1>", lambda _event: self.open_selected_change(self.posture_changes_tree))
        self.posture_changes_tree.bind("<<TreeviewSelect>>", lambda _event: self._remember_selected_change(self.posture_changes_tree))
        self.app._button(panel, "Open Detailed Change", lambda: self.open_selected_change(self.posture_changes_tree)).grid(row=1, column=0, sticky="e", pady=(10, 0))

    def _build_timeline(self) -> None:
        frame = self._frame("posture_timeline")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        self._build_filter_bar(frame, "Forensic append-only security change history", row=0)
        panel = self.app._card(frame, padx=12, pady=12)
        panel.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.posture_timeline_tree = ttk.Treeview(
            panel,
            columns=("time", "severity", "direction", "component", "change", "action", "audit"),
            show="headings",
        )
        self._configure_tree(self.posture_timeline_tree, (("time", 145), ("severity", 90), ("direction", 125), ("component", 150), ("change", 250), ("action", 330), ("audit", 140)))
        self.posture_timeline_tree.grid(row=0, column=0, sticky="nsew")
        self.posture_timeline_tree.bind("<Double-1>", lambda _event: self.open_selected_change(self.posture_timeline_tree))

    def _build_snapshots(self) -> None:
        frame = self._frame("posture_snapshots")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=2)
        frame.rowconfigure(2, weight=1)
        controls = self.app._card(frame, padx=16, pady=12)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        tk.Label(controls, text="Select exactly two snapshots to compare", bg=self._color("panel"), fg=self._color("text"), font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky="w")
        self.app._button(controls, "Compare Selected", self.compare_selected_snapshots, variant="primary").grid(row=0, column=1)
        panel = self.app._card(frame, padx=12, pady=12)
        panel.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.posture_snapshot_tree = ttk.Treeview(panel, columns=("time", "score", "coverage", "machine", "windows", "boot", "id"), show="headings", selectmode="extended")
        self._configure_tree(self.posture_snapshot_tree, (("time", 150), ("score", 70), ("coverage", 80), ("machine", 130), ("windows", 180), ("boot", 150), ("id", 240)))
        self.posture_snapshot_tree.grid(row=0, column=0, sticky="nsew")
        diff = self.app._card(frame, padx=12, pady=12)
        diff.grid(row=2, column=0, sticky="nsew", pady=(12, 0))
        diff.columnconfigure(0, weight=1)
        diff.rowconfigure(1, weight=1)
        self.posture_compare_summary_var = tk.StringVar(value="No snapshot comparison selected.")
        tk.Label(diff, textvariable=self.posture_compare_summary_var, bg=self._color("panel"), fg=self._color("muted"), font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.posture_compare_tree = ttk.Treeview(diff, columns=("severity", "direction", "component", "setting", "old", "new"), show="headings", height=6)
        self._configure_tree(self.posture_compare_tree, (("severity", 90), ("direction", 125), ("component", 150), ("setting", 230), ("old", 200), ("new", 200)))
        self.posture_compare_tree.grid(row=1, column=0, sticky="nsew")
        self.posture_compare_tree.bind("<Double-1>", lambda _event: self.open_selected_change(self.posture_compare_tree))

    def _build_detail(self) -> None:
        frame = self._frame("posture_change")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        controls = self.app._card(frame, padx=14, pady=10)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(1, weight=1)
        self.app._button(controls, "Back to Recent Changes", lambda: self.app.show_view("posture_changes")).grid(row=0, column=0, sticky="w")
        tk.Label(controls, text="Review only - no automatic remediation", bg=self._color("panel"), fg=self._color("medium"), font=("Segoe UI", 9, "bold")).grid(row=0, column=1, sticky="e")
        panel = self.app._card(frame, padx=12, pady=12)
        panel.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.posture_detail_text = tk.Text(panel, wrap="word", relief="flat", bg=self._color("panel_soft"), fg=self._color("text"), font=("Consolas", 10), padx=16, pady=14)
        self.posture_detail_text.grid(row=0, column=0, sticky="nsew")
        self._set_detail("Select a posture change from Recent Changes, Timeline, or a snapshot comparison.")

    def _build_filter_bar(self, parent: tk.Frame, title: str, *, row: int) -> None:
        controls = self.app._card(parent, padx=14, pady=10)
        controls.grid(row=row, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        tk.Label(controls, text=title, bg=self._color("panel"), fg=self._color("text"), font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky="w")
        range_box = ttk.Combobox(controls, textvariable=self.range_var, values=tuple(TIME_RANGE_LABELS), state="readonly", width=16)
        range_box.grid(row=0, column=1, padx=(8, 0))
        range_box.bind("<<ComboboxSelected>>", lambda _event: self.refresh_changes())
        self.component_box = ttk.Combobox(controls, textvariable=self.component_var, values=("All components",), state="readonly", width=22)
        self.component_box.grid(row=0, column=2, padx=(8, 0))
        self.component_box.bind("<<ComboboxSelected>>", lambda _event: self.refresh_changes())
        direction_box = ttk.Combobox(
            controls,
            textvariable=self.direction_var,
            values=("All directions", "Degradation", "Positive Improvement", "Neutral", "Coverage"),
            state="readonly",
            width=19,
        )
        direction_box.grid(row=0, column=3, padx=(8, 0))
        direction_box.bind("<<ComboboxSelected>>", lambda _event: self.refresh_changes())
        tk.Checkbutton(
            controls,
            text="Critical Only",
            variable=self.critical_only_var,
            command=self.refresh_changes,
            bg=self._color("panel"),
            fg=self._color("text"),
            activebackground=self._color("panel"),
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        ).grid(row=0, column=4, padx=(10, 0))

    def collect_now(self, select_view: bool = True) -> bool:
        if self.collecting:
            self.app.status_var.set("Security posture collection is already running")
            return False
        if self.closed:
            self.app.status_var.set("Security posture collection is unavailable while IronShield is closing")
            return False
        self.collecting = True
        self.cancel_event = threading.Event()
        self._set_collect_button_state("disabled")
        self.app.status_var.set("Collecting read-only Windows security posture...")
        parent_run_id = self.app.guided_session_id if self.app.guided_run_active else None

        def progress(monitor: str, completed: int, total: int) -> None:
            self.app.ui_queue.put(("posture_progress", (monitor, completed, total)))

        def worker() -> None:
            try:
                result = self.service.collect(self.cancel_event, progress)
                prepared = None
                if self.prepare_result is not None and not result.cancelled:
                    try:
                        prepared = self.prepare_result(result, parent_run_id)
                    except Exception as exc:
                        prepared = exc  # The authoritative posture commit still succeeded.
                self.app.ui_queue.put(("posture_complete", (result, select_view, prepared)))
            except Exception as exc:
                self.app.ui_queue.put(("posture_error", exc))

        self.worker_thread = threading.Thread(
            target=worker,
            daemon=False,
            name="IronShieldPostureCollection",
        )
        self.worker_thread.start()
        return True

    def collection_complete(self, payload) -> None:
        result, select_view, prepared = payload
        self.collecting = False
        self.cancel_event = None
        self.worker_thread = None
        self._set_collect_button_state("normal")
        projection_error = ""
        try:
            if self.project_result is not None and not result.cancelled:
                self.project_result(result, prepared)
        except Exception as exc:  # Authoritative posture commit already succeeded.
            projection_error = str(exc)
            log_operation(
                "posture_workspace_projection_failed",
                level="error",
                details={"snapshot_id": result.snapshot.snapshot_id, "error": projection_error},
            )
        finally:
            self.current_snapshot = result.snapshot
            self.refresh()
            warning_count = len(result.collection_warnings)
            if result.cancelled:
                message = "Security posture collection cancelled; partial immutable snapshot retained"
            elif result.complete:
                message = "Security posture snapshot collected"
            else:
                message = "Partial security posture snapshot collected"
            if warning_count:
                message += f" with {warning_count} coverage warning(s)"
            if projection_error:
                message += "; workspace projection failed"
            self.app.status_var.set(message)
            if select_view:
                self.app.show_view("posture_dashboard")
            self.schedule_next()

    def collection_error(self, error: object) -> None:
        self.collecting = False
        self.cancel_event = None
        self.worker_thread = None
        self._set_collect_button_state("normal")
        self.app.status_var.set(f"Security posture collection failed: {error}")
        self.schedule_next()

    def collection_progress(self, payload: tuple[str, int, int]) -> None:
        monitor, completed, total = payload
        label = str(monitor).replace("_", " ").title()
        self.app.status_var.set(f"Posture: {label} ({completed}/{total})")

    def schedule_initial(self) -> None:
        # Reconcile at every application start so changes made while IronShield
        # was closed become visible against the last immutable snapshot.
        self.change_signal.start(
            lambda source: self.app.ui_queue.put(("posture_change_signal", source))
        )
        self.timer_id = self.app.after(1200, lambda: self.collect_now(False))

    def notification_received(self, source: object) -> None:
        """Debounce native registry events and collect on the Tk UI thread."""

        if self.closed:
            return
        if self.notification_timer_id is not None:
            try:
                self.app.after_cancel(self.notification_timer_id)
            except tk.TclError:
                pass
        log_operation("posture_change_signal", details={"source": str(source)})
        self.notification_timer_id = self.app.after(2000, self._collect_from_notification)

    def _collect_from_notification(self) -> None:
        self.notification_timer_id = None
        if self.closed:
            return
        if self.collecting:
            self.notification_timer_id = self.app.after(2000, self._collect_from_notification)
            return
        self.collect_now(False)

    def schedule_next(self) -> None:
        if self.closed:
            return
        if self.timer_id is not None:
            try:
                self.app.after_cancel(self.timer_id)
            except tk.TclError:
                pass
        self.timer_id = self.app.after(self.interval_ms, lambda: self.collect_now(False))

    def close(self) -> None:
        self.closed = True
        self.change_signal.stop()
        if self.timer_id is not None:
            try:
                self.app.after_cancel(self.timer_id)
            except tk.TclError:
                pass
            self.timer_id = None
        if self.notification_timer_id is not None:
            try:
                self.app.after_cancel(self.notification_timer_id)
            except tk.TclError:
                pass
            self.notification_timer_id = None
        if self.cancel_event is not None:
            self.cancel_event.set()
        worker = self.worker_thread
        if worker is not None and worker.is_alive() and worker is not threading.current_thread():
            worker.join(timeout=10.0)
        history_worker = self.history_worker
        if history_worker is not None and history_worker.is_alive():
            history_worker.join(timeout=10.0)

    def refresh(self) -> None:
        if self.closed:
            return
        if self.history_refreshing:
            self.history_refresh_pending = True
            return
        self.history_refreshing = True

        def worker():
            try:
                with self.storage.transaction():
                    payload = self._read_history()
            except Exception as exc:
                payload = exc
            self.app.ui_queue.put(("posture_history", payload))

        self.history_worker = threading.Thread(target=worker, daemon=True, name="IronShieldPostureHistory")
        self.history_worker.start()

    def _read_history(self):
        audit_warning = ""
        audit_integrity = self.storage.validate_audit_chain()
        snapshot_integrity = self.storage.validate_snapshot_tail_checkpoint()
        if not snapshot_integrity.valid:
            raise PostureIntegrityError(snapshot_integrity.error)
        if not audit_integrity.valid:
            if "truncated tail" not in audit_integrity.error.casefold():
                raise PostureIntegrityError(audit_integrity.error)
            audit_warning = audit_integrity.error
        latest = self.storage.latest_snapshot()
        audit_entries = self.storage.list_audit_entries()
        snapshot_entries = self.storage.list_snapshot_entries(newest_first=True)
        snapshots = []
        history_error = ""
        try:
            for entry in snapshot_entries[:500]:
                snapshot = self.storage.load_snapshot_entry(entry)
                if isinstance(snapshot, PostureSnapshot):
                    snapshots.append((entry.sequence, snapshot))
        except (PostureStorageError, ValueError) as exc:
            history_error = str(exc)
            snapshots = []
        return audit_warning, latest, audit_entries, snapshot_entries, snapshots, history_error

    def apply_history(self, payload) -> None:
        self.history_refreshing = False
        self.history_worker = None
        if self.closed:
            return
        if self.history_refresh_pending:
            self.history_refresh_pending = False
            self.refresh()
            return
        if isinstance(payload, Exception):
            exc = payload
            self.current_snapshot = None
            self.current_changes = []
            self.score_var.set("--")
            self.coverage_var.set("--")
            self.snapshot_count_var.set("--")
            self.change_count_var.set("--")
            self.critical_count_var.set("--")
            self.last_collection_var.set(f"Posture history integrity warning: {exc}")
            self._refresh_status_trees()
            self.refresh_changes()
            self.posture_snapshot_tree.delete(*self.posture_snapshot_tree.get_children())
            self.app._set_tree_empty(
                self.posture_snapshot_tree,
                "Posture history needs review",
                "The local audit/index integrity check failed. Existing history was not overwritten.",
            )
            if hasattr(self.app, "status_var"):
                self.app.status_var.set("Posture history integrity check failed; existing records were preserved")
            return
        audit_warning, latest, audit_entries, snapshot_entries, snapshots, history_error = payload
        self.current_snapshot = latest if isinstance(latest, PostureSnapshot) else None
        self.audit_by_change_id = {
            entry.change.change_id: entry
            for entry in audit_entries
            if hasattr(entry, "change") and hasattr(entry.change, "change_id")
        }
        self.current_changes = [entry.change for entry in audit_entries if hasattr(entry, "change")]
        self.snapshot_count_var.set(str(len(snapshot_entries)))
        self.change_count_var.set(str(len(self.current_changes)))
        self.critical_count_var.set(str(sum(1 for change in self.current_changes if change.severity.value == "Critical")))
        if self.current_snapshot is None:
            self.score_var.set("--")
            self.coverage_var.set("--")
            self.last_collection_var.set("No posture snapshot has been collected yet. Collection is read-only and requires no remediation permission.")
        else:
            self.score_var.set(str(self.current_snapshot.score))
            self.coverage_var.set(f"{self.current_snapshot.coverage_percent:.0f}%")
            self.last_collection_var.set(
                f"Last snapshot: {self.current_snapshot.collected_at}  |  "
                f"{'Cancelled partial' if self.current_snapshot.cancelled else ('Complete' if self.current_snapshot.complete else 'Partial')}  |  "
                f"{self.current_snapshot.machine.windows_caption} build {self.current_snapshot.machine.windows_build}  |  "
                f"Boot ID {self.current_snapshot.machine.boot_id[:12]}..."
            )
        if audit_warning:
            self.last_collection_var.set(
                f"Posture audit integrity warning: {audit_warning} "
                "The validated prefix remains readable; the incomplete suffix will be quarantined before the next append."
            )
            if hasattr(self.app, "status_var"):
                self.app.status_var.set("Posture audit has a crash-truncated tail; validated history was preserved")
        self._refresh_status_trees()
        self.refresh_changes()
        self._refresh_snapshots(snapshots, history_error)

    def _refresh_status_trees(self) -> None:
        for tree in (self.posture_important_tree, self.posture_status_tree):
            tree.delete(*tree.get_children())
        if self.current_snapshot is None:
            self.app._set_tree_empty(self.posture_important_tree, "No posture snapshot", "Collect a snapshot to review important controls.")
            self.app._set_tree_empty(self.posture_status_tree, "No posture snapshot", "Collect a snapshot to review current Windows security state.")
            return
        by_id = self.current_snapshot.setting_map
        for setting_id in IMPORTANT_SETTINGS:
            setting = by_id.get(setting_id)
            if setting is None:
                component, name = SETTING_LABELS[setting_id]
                self.posture_important_tree.insert(
                    "",
                    "end",
                    values=("Unavailable", component, name, "Monitor did not return this control"),
                    tags=("Unavailable",),
                )
                continue
            self.posture_important_tree.insert("", "end", values=(setting.state.value, setting.component, setting.name, setting.source), tags=(self._state_tag(setting.state),))
        for setting in self.current_snapshot.settings:
            value = self._short_value(setting.value, 110)
            self.posture_status_tree.insert(
                "",
                "end",
                values=(setting.state.value, setting.component, setting.name, value, setting.source),
                tags=(self._state_tag(setting.state),),
            )
        for setting_id, (component, name) in SETTING_LABELS.items():
            if setting_id in by_id:
                continue
            self.posture_status_tree.insert(
                "",
                "end",
                values=("Unavailable", component, name, "Not collected", "Monitor failed or omitted the setting"),
                tags=("Unavailable",),
            )

    def refresh_changes(self) -> None:
        component = self.component_var.get()
        direction = self.direction_var.get()
        selected = filter_changes(
            self.current_changes,
            PostureChangeFilter(
                time_range=TIME_RANGE_LABELS.get(self.range_var.get(), PostureTimeRange.ALL),
                critical_only=self.critical_only_var.get(),
                component=None if component == "All components" else component,
                direction=None if direction == "All directions" else direction,
            ),
        )
        components = sorted({change.component for change in self.current_changes if change.component}, key=str.casefold)
        values = ("All components", *components)
        for box in self._component_boxes():
            box.configure(values=values)
        if self.component_var.get() not in values:
            self.component_var.set("All components")
        for tree in (self.posture_changes_tree, self.posture_timeline_tree):
            tree.delete(*tree.get_children())
        self.change_by_item.clear()
        if not selected:
            self.app._set_tree_empty(self.posture_changes_tree, "No matching posture changes", "Collect another snapshot or broaden the filters.")
            self.app._set_tree_empty(self.posture_timeline_tree, "No matching timeline entries", "The append-only history has no entries for this filter.")
            return
        for change in selected:
            row = change_row(change)
            item = self.posture_changes_tree.insert(
                "",
                "end",
                values=(row.timestamp, row.severity, row.direction, row.component, row.setting, self._short_value(change.old_value), self._short_value(change.new_value)),
                tags=("Improvement" if change.direction is ChangeDirection.IMPROVEMENT else row.severity,),
            )
            self.change_by_item[f"changes:{item}"] = change
            timeline_item = self.posture_timeline_tree.insert(
                "",
                "end",
                values=(row.timestamp, row.severity, row.direction, row.component, row.setting, change.recommended_action, change.change_id[:12]),
                tags=("Improvement" if change.direction is ChangeDirection.IMPROVEMENT else row.severity,),
            )
            self.change_by_item[f"timeline:{timeline_item}"] = change

    def _refresh_snapshots(self, snapshots, history_error="") -> None:
        self.posture_snapshot_tree.delete(*self.posture_snapshot_tree.get_children())
        self.snapshot_by_item.clear()
        try:
            if history_error:
                raise PostureIntegrityError(history_error)
            if not snapshots:
                self.app._set_tree_empty(self.posture_snapshot_tree, "No snapshot history", "Collect the first immutable security posture snapshot.")
                return
            for sequence, snapshot in snapshots:
                item = self.posture_snapshot_tree.insert(
                    "",
                    "end",
                    values=(snapshot.collected_at, snapshot.score, f"{snapshot.coverage_percent:.0f}%", snapshot.machine.machine_name, f"{snapshot.machine.windows_caption} {snapshot.machine.windows_build}", snapshot.machine.boot_id[:14], snapshot.snapshot_id),
                )
                self.snapshot_by_item[item] = (sequence, snapshot)
        except (PostureStorageError, ValueError) as exc:
            self.posture_snapshot_tree.delete(*self.posture_snapshot_tree.get_children())
            self.app._set_tree_empty(
                self.posture_snapshot_tree,
                "Snapshot history integrity warning",
                "An older immutable snapshot could not be validated. Existing files were preserved.",
            )
            self.app.status_var.set(f"Posture snapshot history needs review: {exc}")
            log_operation("posture_snapshot_history_failed", level="error", details={"error": str(exc)})

    def compare_selected_snapshots(self) -> None:
        selected = [self.snapshot_by_item[item] for item in self.posture_snapshot_tree.selection() if item in self.snapshot_by_item]
        if len(selected) != 2:
            messagebox.showinfo("IronShield", "Select exactly two posture snapshots to compare.")
            return
        selected.sort(key=lambda item: item[0])
        older, newer = selected[0][1], selected[1][1]
        changes = self.storage.compare_snapshots(older.snapshot_id, newer.snapshot_id)
        self.posture_compare_tree.delete(*self.posture_compare_tree.get_children())
        self.compare_change_by_item.clear()
        self.posture_compare_summary_var.set(f"{older.collected_at} -> {newer.collected_at}: {len(changes)} change(s)")
        if not changes:
            self.app._set_tree_empty(self.posture_compare_tree, "No configuration drift", "The selected snapshots contain equivalent observed settings.")
            return
        for change in changes:
            row = change_row(change)
            item = self.posture_compare_tree.insert(
                "",
                "end",
                values=(row.severity, row.direction, row.component, row.setting, self._short_value(change.old_value), self._short_value(change.new_value)),
                tags=("Improvement" if change.direction is ChangeDirection.IMPROVEMENT else row.severity,),
            )
            self.compare_change_by_item[item] = change

    def _remember_selected_change(self, tree: ttk.Treeview) -> None:
        change = self._selected_change(tree)
        if change is not None:
            self.selected_change = change

    def open_selected_change(self, tree: ttk.Treeview) -> None:
        change = self._selected_change(tree)
        if change is None:
            return
        self.selected_change = change
        audit = self.audit_by_change_id.get(change.change_id)
        self._set_detail(format_change_detail(change, audit))
        self.app.show_view("posture_change")

    def _selected_change(self, tree: ttk.Treeview) -> PostureChange | None:
        selected = tree.selection()
        if not selected:
            return None
        item = selected[0]
        if tree is self.posture_changes_tree:
            return self.change_by_item.get(f"changes:{item}")
        if tree is self.posture_timeline_tree:
            return self.change_by_item.get(f"timeline:{item}")
        if tree is self.posture_compare_tree:
            return self.compare_change_by_item.get(item)
        return None

    def _set_detail(self, text: str) -> None:
        self.posture_detail_text.configure(state="normal")
        self.posture_detail_text.delete("1.0", "end")
        self.posture_detail_text.insert("1.0", text)
        self.posture_detail_text.configure(state="disabled")

    def _configure_tree(self, tree: ttk.Treeview, columns: tuple[tuple[str, int], ...]) -> None:
        for name, width in columns:
            tree.heading(name, text=name.replace("_", " ").title())
            tree.column(name, width=width, minwidth=60, stretch=True)
        self.app._tag_tree(tree)
        tree.tag_configure("Enabled", foreground=self._color("clean"))
        tree.tag_configure("Disabled", foreground=self._color("high"))
        tree.tag_configure("Unknown", foreground=self._color("muted"))
        tree.tag_configure("Unavailable", foreground=self._color("muted"))
        tree.tag_configure("Improvement", foreground=self._color("clean"))

    def _component_boxes(self) -> tuple[ttk.Combobox, ...]:
        boxes: list[ttk.Combobox] = []
        for view in (self.app.views.get("posture_changes"), self.app.views.get("posture_timeline")):
            if view is None:
                continue
            for child in view.winfo_children():
                for nested in child.winfo_children():
                    if isinstance(nested, ttk.Combobox) and str(nested.cget("textvariable")) == str(self.component_var):
                        boxes.append(nested)
        return tuple(boxes)

    def _set_collect_button_state(self, state: str) -> None:
        if hasattr(self, "collect_button"):
            self.collect_button.configure(state=state)

    def _state_tag(self, state: SettingState) -> str:
        if state is SettingState.ENABLED:
            return "Enabled"
        if state is SettingState.DISABLED:
            return "Disabled"
        if state in {SettingState.UNKNOWN, SettingState.UNAVAILABLE}:
            return state.value
        return "Low"

    @staticmethod
    def _short_value(value: object, limit: int = 70) -> str:
        text = format_posture_value(value).replace("\n", " ")
        return text if len(text) <= limit else text[: limit - 1] + "..."

    def _color(self, name: str) -> str:
        from .theme import COLORS
        return COLORS[name]
