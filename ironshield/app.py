from __future__ import annotations

import json
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from .audits import ProcessSnapshot, StartupAuditor, list_removable_drives
from .background_ingestion import prepare_collection
from concurrent.futures import ThreadPoolExecutor
from .change_diary import (
    ChangeDiary,
    build_change_diary,
    change_diary_summary_text,
    latest_change_diary,
    project_change_diary,
)
from .evidence import CollectionRun, EvidenceItem
from .health.models import (
    HealthAssessment,
    HealthSignal,
    HealthTrendPoint,
)
from .health.presentation import (
    AttentionItemState,
    dashboard_state,
    recent_protection_activity,
    trend_chart_series,
)
from .health.service import HealthReconciliationResult, HealthService
from .health.settings import open_windows_settings
from .health.storage import HealthHistoryStorage
from .models import AuditItem, BehaviorSummary, ProcessItem, ScanFinding, ScanSummary, TimelineEvent
from .paths import app_data_dir, reports_dir
from .operations import endpoint_status, log_operation
from .joint_check import run_joint_check, save_result as save_joint_result, result_text as joint_result_text, load_latest as load_latest_joint
from .joint_check import refresh_joint_check, load_check as load_joint_check
from .joint_review import ingest_joint_check
from .policy import PolicyError, fail_safe_policy, load_policy
from .posture.background import prepare_posture_projection
from .posture.monitors import MachineContextCollector, default_monitors
from .posture.service import PostureService
from .posture.storage import PostureStorage
from .posture.windows_sources import PowerShellJsonSource, RegistryValueSource
from .posture_ui import PostureViews
from .quarantine import QuarantineRecord, QuarantineVault
from .reports import export_html, export_json, export_markdown
from .providers import collection_statuses, collection_complete, provider_statuses_from_mapping
from .rules_catalog import why_this_matters
from .scanner import MalwareRiskScanner, ScanProgress
from .telemetry import BehaviorCollector
from .safe_io import safe_write_text
from .file_safety import validate_output
from .redaction import redact
from .ui_state import (
    PRIMARY_GROUPS,
    VIEW_TITLES,
    VIEW_TO_GROUP,
    default_view_for_group,
    health_presentation,
    home_outcome,
    workplace_mode_text,
)
from .usn_journal import UsnJournalDelta, UsnJournalProvider, UsnOperationResult, normalize_volume
from .watcher import FolderWatcher
from .workspace import BaselineDiff, CaseRecord, TriageRecord, WorkspaceStore, event_fingerprint_from_evidence


from .theme import COLORS, configure_theme, dark_titlebar
from .dashboard_ui import build_overview, update_overview, draw_shield



class HoverTooltip:
    def __init__(self, parent: tk.Misc) -> None:
        self.parent = parent
        self.window: tk.Toplevel | None = None

    def show(self, text: str, x: int, y: int) -> None:
        self.hide()
        if not text:
            return
        window = tk.Toplevel(self.parent)
        window.wm_overrideredirect(True)
        window.wm_geometry(f"+{x + 14}+{y + 12}")
        label = tk.Label(
            window,
            text=text,
            justify="left",
            wraplength=360,
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            relief="solid",
            bd=1,
            padx=10,
            pady=8,
            font=("Segoe UI", 9),
        )
        label.pack()
        self.window = window

    def hide(self) -> None:
        if self.window is not None:
            try:
                self.window.destroy()
            except tk.TclError:
                pass
            self.window = None


class IronShieldApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        try:
            self.policy = load_policy()
        except PolicyError as exc:
            self.policy = fail_safe_policy(str(exc))
        self.title(f"IronShield - {self.policy.mode.title()} Mode")
        self.geometry("1440x960")
        self.minsize(1180, 760)
        self.configure(bg=COLORS["bg"])

        self.scanner = MalwareRiskScanner(policy=self.policy)
        self.vault = QuarantineVault(remediation_enabled=self.policy.remediation_enabled)
        self.startup_auditor = StartupAuditor(self.scanner.signature_checker)
        self.process_snapshot = ProcessSnapshot(self.scanner.signature_checker)
        self.behavior_collector = BehaviorCollector()
        self.usn_provider = UsnJournalProvider()
        self.workspace = WorkspaceStore()
        if self.workspace.storage_error:
            self.after(100, lambda: messagebox.showerror("Saved evidence needs attention", self.workspace.storage_error))
        self.posture_powershell = PowerShellJsonSource()
        self.posture_registry = RegistryValueSource()
        self.posture_storage = PostureStorage(app_data_dir() / "posture")
        self.posture_service = PostureService(
            default_monitors(),
            self.posture_storage,
            MachineContextCollector(self.posture_powershell),
            powershell_source=self.posture_powershell,
            registry_source=self.posture_registry,
        )
        self.health_storage = HealthHistoryStorage(app_data_dir() / "health")
        self.health_service = HealthService(
            self.health_storage,
            self.posture_storage,
            self.workspace,
        )
        if self.policy.managed:
            retention = self.workspace.apply_retention(
                self.policy.detailed_evidence_retention_days,
                self.policy.finding_metadata_retention_days,
            )
            if retention["redacted"] or retention["removed"]:
                log_operation("workspace_retention_applied", details=retention)
        self.ui_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self.collection_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="IronShieldHistory")
        self.scan_progress_lock = threading.Lock()
        self.scan_progress_pending = False
        self.scan_progress_latest = None

        self.current_summary: ScanSummary | None = None
        self.current_findings: list[ScanFinding] = []
        self.current_startup: list[AuditItem] = []
        self.current_processes: list[ProcessItem] = []
        self.current_behavior: BehaviorSummary | None = None
        self.current_baseline_diff: BaselineDiff | None = None
        self.current_usn_delta: UsnJournalDelta | None = self.workspace.latest_usn_delta()
        self.current_selected_finding: ScanFinding | None = None
        self.finding_by_id: dict[str, ScanFinding] = {}
        self.timeline_event_by_id: dict[str, TimelineEvent] = {}
        self.triage_by_id: dict[str, TriageRecord] = {}
        self.case_by_id: dict[str, CaseRecord] = {}
        self.investigation_entry_by_id: dict[str, object] = {}
        self.investigation_search_by_id: dict[str, object] = {}
        self.current_investigation_evidence_id: str | None = None
        self.quarantine_by_id: dict[str, QuarantineRecord] = {}
        self.scan_cancel_event: threading.Event | None = None
        self.scan_in_progress = False
        self.active_scan_scope = "unspecified"
        self.current_summary_scope = "unspecified"
        self.usn_operation_in_progress = False

        self.nav_buttons: dict[str, tk.Button] = {}
        self.subnav_buttons: dict[str, tk.Button] = {}
        self.views: dict[str, tk.Frame] = {}
        self.current_view = "home"
        self.current_group = "home"
        self.group_last_views = {group: default_view_for_group(group) for group in PRIMARY_GROUPS}
        self.endpoint_health: dict[str, object] | None = None
        self.health_check_in_progress = False
        self.health_reconcile_in_progress = False
        self.health_reconcile_source: str | None = None
        self.pending_health_reconcile: tuple[str, dict[str, object] | None] | None = None
        self.current_health_assessment: HealthAssessment | None = None
        self.current_health_trend: tuple[HealthTrendPoint, ...] = ()
        self.health_attention_by_item: dict[str, AttentionItemState] = {}
        self.selected_health_attention: AttentionItemState | None = None
        self.onboarding_window: tk.Toplevel | None = None
        self.finding_review_buttons: list[tk.Button] = []
        self.guided_run_active = False
        self.guided_session_id: str | None = None
        self.guided_finalizing = False
        self.guided_pending_steps: set[str] = set()
        self.guide_step_ids: dict[str, str] = {}
        self.change_diary_by_item: dict[str, EvidenceItem] = {}
        self.selected_change_diary_evidence: EvidenceItem | None = None
        self.quarantine_records: list[QuarantineRecord] = []
        self.reason_tooltip = HoverTooltip(self)

        self.watcher = FolderWatcher(
            MalwareRiskScanner(policy=self.policy),
            on_finding=lambda finding: self.ui_queue.put(("watch_finding", finding)),
            on_status=lambda status: self.ui_queue.put(("status", status)),
        )

        self._configure_style()
        self._build_shell()
        self._bind_shortcuts()
        self._refresh_quarantine()
        self._refresh_workspace_views()
        self.show_view("home")
        try:
            startup_assessment = self.health_storage.latest()
            startup_trend = self.health_storage.daily_trend(days=30)
        except Exception as exc:
            startup_assessment = None
            startup_trend = ()
            log_operation(
                "health_history_startup_read_failed",
                level="warning",
                details={"error": str(exc)},
            )
        self._apply_health_dashboard(startup_assessment, startup_trend)
        self.after(150, self._drain_queue)
        self.after(250, self.refresh_endpoint_health)
        self.after(500, self._show_first_run_onboarding)
        self.after(900, self.posture_views.schedule_initial)
        self.protocol("WM_DELETE_WINDOW", self._close)
        log_operation("gui_started", details={"policy_version": self.policy.policy_version, "mode": self.policy.mode})

    def _configure_style(self) -> None:
        self.style = configure_theme(self)
        self.after(100, lambda: dark_titlebar(self))

    def _bind_shortcuts(self) -> None:
        for index, group in enumerate(PRIMARY_GROUPS, start=1):
            self.bind_all(f"<Control-Key-{index}>", lambda _event, name=group: self.show_group(name))
        self.bind_all("<F5>", lambda _event: self.refresh_endpoint_health())
        self.bind_all("<Control-g>", lambda _event: self.start_guided_health_check())

    def _build_shell(self) -> None:
        shell = tk.Frame(self, bg=COLORS["bg"])
        shell.pack(fill="both", expand=True)
        shell.columnconfigure(1, weight=1)
        shell.rowconfigure(0, weight=1)

        sidebar = tk.Frame(shell, bg=COLORS["sidebar"], width=230)
        sidebar.grid(row=0, column=0, sticky="ns")
        sidebar.grid_propagate(False)
        self._build_sidebar(sidebar)

        main = tk.Frame(shell, bg=COLORS["bg"])
        main.grid(row=0, column=1, sticky="nsew")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(4, weight=1)

        self.view_title_var = tk.StringVar(value="Home")
        self.view_subtitle_var = tk.StringVar(value="Friendly security checkup")
        self.status_var = tk.StringVar(value="Ready")

        header = tk.Frame(main, bg=COLORS["bg"])
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 8))
        header.columnconfigure(0, weight=1)
        tk.Label(
            header,
            textvariable=self.view_title_var,
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Segoe UI", 23, "bold"),
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            header,
            textvariable=self.view_subtitle_var,
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            font=("Segoe UI", 10),
        ).grid(row=1, column=0, sticky="w", pady=(3, 0))
        tk.Label(
            header,
            textvariable=self.status_var,
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
        ).grid(row=0, column=1, rowspan=2, sticky="e")

        self._build_endpoint_health_banner(main)
        self._build_subnavigation(main)
        self._build_scan_session(main)

        self.content = tk.Frame(main, bg=COLORS["bg"])
        self.content.grid(row=4, column=0, sticky="nsew", padx=24, pady=(8, 24))
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)

        self._build_home_view()
        self._build_guide_view()
        self._build_scan_view()
        self._build_watcher_view()
        self._build_startup_view()
        self._build_process_view()
        self._build_behavior_view()
        self._build_investigations_view()
        self._build_change_diary_view()
        self._build_cases_view()
        self._build_triage_view()
        self._build_baselines_view()
        self._build_allowlist_view()
        self._build_quarantine_view()
        self._build_reports_view()
        self.posture_views = PostureViews(
            self,
            self.posture_service,
            self.posture_storage,
            project_result=self._project_posture_result,
            prepare_result=lambda result, parent: prepare_posture_projection(self.workspace.path, result, parent),
        )
        self.posture_views.build()

    def _build_sidebar(self, sidebar: tk.Frame) -> None:
        mark = tk.Canvas(sidebar, width=72, height=65, bg=COLORS["sidebar"], highlightthickness=0)
        mark.pack(anchor="w", padx=22, pady=(24, 0))
        draw_shield(mark, 34, 29)
        tk.Label(
            sidebar,
            text="IRONSHIELD",
            bg=COLORS["sidebar"],
            fg="#ffffff",
            font=("Segoe UI", 22, "bold"),
        ).pack(anchor="w", padx=22, pady=(6, 0))
        tk.Label(
            sidebar,
            text="Windows security, understood.",
            bg=COLORS["sidebar"],
            fg=COLORS["sidebar_muted"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", padx=24, pady=(0, 24))

        for key, (label, _views) in PRIMARY_GROUPS.items():
            button = tk.Button(
                sidebar,
                text={"home": "Overview", "scan": "Scan & inspect", "review": "Review findings", "posture": "Windows protection", "investigate": "Investigations", "reports": "Reports"}.get(key, label),
                anchor="w",
                command=lambda name=key: self.show_view("home") if name == "home" else self.show_group(name),
                bg=COLORS["sidebar"],
                fg="#ffffff",
                activebackground=COLORS["sidebar_active"],
                activeforeground="#ffffff",
                relief="flat",
                bd=0,
                padx=18,
                pady=11,
                font=("Segoe UI", 10, "bold"),
                cursor="hand2",
            )
            button.pack(fill="x", padx=12, pady=2)
            self.nav_buttons[key] = button

        self._button(sidebar, "Windows Companion", self.open_windows_companion).pack(fill="x", padx=14, pady=(18, 0))

        footer = tk.Frame(sidebar, bg=COLORS["sidebar"])
        footer.pack(side="bottom", fill="x", padx=18, pady=18)
        self.sidebar_mode_var = tk.StringVar(value=workplace_mode_text(self.policy))
        tk.Label(
            footer,
            textvariable=self.sidebar_mode_var,
            bg=COLORS["sidebar"],
            fg="#8bd3b2" if self.policy.managed else "#ffffff",
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        tk.Label(
            footer,
            text="Inspect. Understand. Decide.",
            bg=COLORS["sidebar"],
            fg=COLORS["sidebar_muted"],
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(2, 0))

    def _build_endpoint_health_banner(self, parent: tk.Frame) -> None:
        self.health_banner = self._card(parent, padx=16, pady=11)
        self.health_banner.grid(row=1, column=0, sticky="ew", padx=24, pady=(4, 5))
        self.health_banner.columnconfigure(0, weight=1)
        initial = health_presentation(None, self.policy)
        self.health_title_var = tk.StringVar(value=initial["title"])
        self.health_detail_var = tk.StringVar(value=initial["detail"])
        self.health_badges_var = tk.StringVar(value=initial["badges"])
        tk.Label(
            self.health_banner,
            textvariable=self.health_title_var,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            self.health_banner,
            textvariable=self.health_detail_var,
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 8),
            wraplength=720,
            justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))
        tk.Label(
            self.health_banner,
            textvariable=self.health_badges_var,
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 8, "bold"),
            padx=10,
            pady=6,
        ).grid(row=2, column=0, columnspan=2, sticky="ew", pady=(7, 0))
        self._button(self.health_banner, "Refresh", self.refresh_endpoint_health).grid(row=0, column=1, rowspan=2, sticky="e", padx=(14, 0))

    def _build_subnavigation(self, parent: tk.Frame) -> None:
        self.subnav_frame = tk.Frame(parent, bg=COLORS["bg"])
        self.subnav_groups: dict[str, tuple[tk.Frame, dict[str, tk.Button]]] = {}
        self.subnav_frame.grid(row=2, column=0, sticky="ew", padx=24, pady=(3, 2))

    def _render_subnavigation(self, group: str) -> None:
        for frame, _buttons in self.subnav_groups.values():
            frame.grid_remove()
        views = PRIMARY_GROUPS[group][1]
        if len(views) <= 1:
            self.subnav_buttons = {}
            self.subnav_frame.grid_remove()
            return
        self.subnav_frame.grid()
        if group not in self.subnav_groups:
            frame = tk.Frame(self.subnav_frame, bg=COLORS["bg"])
            buttons = {}
            for column, (view, label) in enumerate(views):
                button = self._button(frame, label, lambda key=view: self.show_view(key))
                button.grid(row=0, column=column, padx=(0 if column == 0 else 6, 0), sticky="w")
                buttons[view] = button
            self.subnav_groups[group] = frame, buttons
        frame, self.subnav_buttons = self.subnav_groups[group]
        frame.grid(row=0, column=0, sticky="w")

    def _build_scan_session(self, parent: tk.Frame) -> None:
        card = self._card(parent, padx=18, pady=14)
        card.grid(row=3, column=0, sticky="ew", padx=24, pady=(6, 8))
        self.scan_session_card = card
        card.columnconfigure(1, weight=1)

        self.progress_text_var = tk.StringVar(value="Ready for a scan")
        self.progress_detail_var = tk.StringVar(value="Run a health check or scan a folder when you are ready.")
        self.progress_var = tk.DoubleVar(value=0)

        tk.Label(
            card,
            textvariable=self.progress_text_var,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w")
        self.progress_bar = ttk.Progressbar(card, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=0, column=1, sticky="ew", padx=16)
        self.cancel_scan_button = self._button(card, "Cancel Scan", self.cancel_scan, variant="danger", state="disabled")
        self.cancel_scan_button.grid(row=0, column=2, sticky="e")
        tk.Label(
            card,
            textvariable=self.progress_detail_var,
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9),
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 0))
        card.grid_remove()

    def _build_home_view(self) -> None:
        self._build_health_details_view()
        build_overview(self)

    def refresh_windows_overview(self) -> None:
        if self.guided_run_active:
            self.status_var.set("The guided check is already collecting Windows evidence.")
            return
        self.refresh_endpoint_health()
        self.posture_views.collect_now(False)

    def _build_health_details_view(self) -> None:
        frame = self._view_frame("health_details")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

        self.details_dashboard_canvas = tk.Canvas(
            frame,
            bg=COLORS["bg"],
            highlightthickness=0,
            takefocus=True,
        )
        dashboard_scroll = ttk.Scrollbar(
            frame,
            orient="vertical",
            command=self.details_dashboard_canvas.yview,
        )
        self.details_dashboard_canvas.configure(yscrollcommand=dashboard_scroll.set)
        self.details_dashboard_canvas.grid(row=0, column=0, sticky="nsew")
        dashboard_scroll.grid(row=0, column=1, sticky="ns")
        dashboard = tk.Frame(self.details_dashboard_canvas, bg=COLORS["bg"])
        dashboard.columnconfigure(0, weight=1)
        self.details_dashboard_window = self.details_dashboard_canvas.create_window(
            (0, 0),
            window=dashboard,
            anchor="nw",
        )
        dashboard.bind(
            "<Configure>",
            lambda _event: self.details_dashboard_canvas.configure(
                scrollregion=self.details_dashboard_canvas.bbox("all")
            ),
        )
        self.details_dashboard_canvas.bind(
            "<Configure>",
            lambda event: self.details_dashboard_canvas.itemconfigure(
                self.details_dashboard_window,
                width=event.width,
            ),
        )
        self.details_dashboard_canvas.bind(
            "<MouseWheel>",
            lambda event: self.details_dashboard_canvas.yview_scroll(
                int(-event.delta / 120),
                "units",
            ),
        )

        hero = self._card(dashboard, padx=22, pady=18)
        hero.grid(row=0, column=0, sticky="ew")
        hero.columnconfigure(1, weight=1)
        self.health_gauge_canvas = tk.Canvas(
            hero,
            width=170,
            height=150,
            bg=COLORS["panel"],
            highlightthickness=0,
        )
        self.health_gauge_canvas.grid(
            row=0,
            column=0,
            rowspan=4,
            sticky="w",
            padx=(0, 20),
        )
        self.health_score_var = tk.StringVar(value="--")
        self.health_confidence_var = tk.StringVar(value="Not enough data")
        self.health_label_var = tk.StringVar(value="Collecting security evidence")
        self.health_trend_var = tk.StringVar(value="No prior assessment")
        self.health_refresh_var = tk.StringVar(value="Not refreshed yet")
        self.health_summary_var = tk.StringVar(
            value="Missing data is not treated as healthy or disabled."
        )
        self.home_outcome_title_var = self.health_label_var
        self.home_outcome_detail_var = self.health_summary_var
        tk.Label(
            hero,
            textvariable=self.health_label_var,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 20, "bold"),
        ).grid(row=0, column=1, sticky="w")
        tk.Label(
            hero,
            textvariable=self.health_summary_var,
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 10),
            wraplength=620,
            justify="left",
        ).grid(row=1, column=1, sticky="w", pady=(4, 8))
        hero_status = tk.Frame(hero, bg=COLORS["panel"])
        hero_status.grid(row=2, column=1, sticky="w")
        for column, variable in enumerate(
            (
                self.health_confidence_var,
                self.health_trend_var,
                self.health_refresh_var,
            )
        ):
            tk.Label(
                hero_status,
                textvariable=variable,
                bg=COLORS["panel_soft"],
                fg=COLORS["text"],
                font=("Segoe UI", 8, "bold"),
                padx=9,
                pady=5,
            ).grid(row=0, column=column, padx=(0, 6))
        hero_actions = tk.Frame(hero, bg=COLORS["panel"])
        hero_actions.grid(row=3, column=1, sticky="w", pady=(10, 0))
        self._button(
            hero_actions,
            "Run Full Check",
            self.start_guided_health_check,
            variant="primary",
        ).grid(row=0, column=0, padx=(0, 7))
        self._button(
            hero_actions,
            "Refresh Dashboard",
            lambda: self.refresh_health_assessment("manual-dashboard-refresh"),
        ).grid(row=0, column=1)

        self._button(hero_actions, "Windows Companion", self.open_windows_companion).grid(row=0, column=2, padx=(7, 0))

        daily_answer = tk.Frame(
            hero,
            bg=COLORS["panel_soft"],
            padx=12,
            pady=10,
        )
        daily_answer.grid(
            row=4,
            column=0,
            columnspan=2,
            sticky="ew",
            pady=(14, 0),
        )
        daily_answer.columnconfigure(1, weight=1)
        tk.Label(
            daily_answer,
            text="Today's answer",
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))
        self.health_daily_answer_vars = {
            "overall": tk.StringVar(
                value="Not enough current evidence to say whether the device is broadly okay."
            ),
            "attention": tk.StringVar(
                value="No issue can be prioritized until a read-only snapshot is available."
            ),
            "why": tk.StringVar(
                value="Missing evidence can hide a protection or maintenance gap."
            ),
            "next_step": tk.StringVar(
                value="Refresh Dashboard or run Full Check; IronShield will not change Windows settings."
            ),
            "evidence": tk.StringVar(
                value="No assessment has been observed yet; missing data is not treated as healthy."
            ),
            "changes": tk.StringVar(
                value="No completed comparison yet. Run Full Check twice to establish a trustworthy prior observation."
            ),
        }
        for row, (label, key) in enumerate(
            (
                ("Am I broadly okay?", "overall"),
                ("What needs attention?", "attention"),
                ("Why does it matter?", "why"),
                ("Safe next step", "next_step"),
                ("Evidence limits", "evidence"),
                ("What changed since last check?", "changes"),
            ),
            start=1,
        ):
            tk.Label(
                daily_answer,
                text=label,
                bg=COLORS["panel_soft"],
                fg=COLORS["muted"],
                font=("Segoe UI", 8, "bold"),
                anchor="nw",
            ).grid(row=row, column=0, sticky="nw", padx=(0, 12), pady=2)
            tk.Label(
                daily_answer,
                textvariable=self.health_daily_answer_vars[key],
                bg=COLORS["panel_soft"],
                fg=COLORS["text"],
                font=("Segoe UI", 9),
                wraplength=820,
                justify="left",
                anchor="nw",
            ).grid(row=row, column=1, sticky="ew", pady=2)
        self._button(
            daily_answer,
            "Review changes",
            lambda: self.show_view("change_diary"),
        ).grid(row=7, column=1, sticky="w", pady=(7, 0))

        domains = tk.Frame(dashboard, bg=COLORS["bg"])
        domains.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        for column in range(4):
            domains.columnconfigure(column, weight=1, uniform="health-domains")
        self.health_domain_vars: dict[str, dict[str, tk.StringVar]] = {}
        for column, (domain_id, title) in enumerate(
            (
                ("protection_configuration", "Protection configuration"),
                ("device_security", "Device security"),
                ("security_maintenance", "Security maintenance"),
                ("threat_activity", "Threat activity"),
            )
        ):
            card = self._card(domains, padx=14, pady=12)
            card.grid(
                row=0,
                column=column,
                sticky="nsew",
                padx=(0 if column == 0 else 4, 0 if column == 3 else 4),
            )
            card.columnconfigure(0, weight=1)
            values = {
                "score": tk.StringVar(value="--"),
                "coverage": tk.StringVar(value="0% coverage"),
                "state": tk.StringVar(value="Unknown"),
                "deduction": tk.StringVar(value="Waiting for current evidence."),
            }
            self.health_domain_vars[domain_id] = values
            tk.Label(
                card,
                text=title,
                bg=COLORS["panel"],
                fg=COLORS["muted"],
                font=("Segoe UI", 9, "bold"),
                wraplength=190,
                justify="left",
            ).grid(row=0, column=0, sticky="w")
            tk.Label(
                card,
                textvariable=values["score"],
                bg=COLORS["panel"],
                fg=COLORS["text"],
                font=("Segoe UI", 24, "bold"),
            ).grid(row=1, column=0, sticky="w")
            tk.Label(
                card,
                textvariable=values["state"],
                bg=COLORS["panel_soft"],
                fg=COLORS["text"],
                font=("Segoe UI", 8, "bold"),
                padx=7,
                pady=3,
            ).grid(row=1, column=1, sticky="e")
            tk.Label(
                card,
                textvariable=values["coverage"],
                bg=COLORS["panel"],
                fg=COLORS["muted"],
                font=("Segoe UI", 8),
            ).grid(row=2, column=0, columnspan=2, sticky="w")
            tk.Label(
                card,
                textvariable=values["deduction"],
                bg=COLORS["panel"],
                fg=COLORS["muted"],
                font=("Segoe UI", 8),
                wraplength=210,
                justify="left",
            ).grid(
                row=3,
                column=0,
                columnspan=2,
                sticky="w",
                pady=(6, 8),
            )
            self._button(
                card,
                "Drill down",
                lambda selected_domain=domain_id: self._show_health_domain(
                    selected_domain
                ),
            ).grid(row=4, column=0, columnspan=2, sticky="ew")

        quick = self._card(dashboard, padx=14, pady=11)
        quick.grid(row=2, column=0, sticky="ew", pady=(12, 0))
        tk.Label(
            quick,
            text="Quick actions",
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9, "bold"),
        ).grid(row=0, column=0, padx=(0, 12))
        for column, (label, command) in enumerate(
            (
                ("Run Full Check", self.start_guided_health_check),
                ("Scan Downloads", self.scan_downloads),
                ("Review Findings", lambda: self.show_view("triage")),
                (
                    "Collect Posture",
                    lambda: self.posture_views.collect_now(False),
                ),
                (
                    "Open Windows Security",
                    lambda: self._open_health_action("windows_security"),
                ),
            ),
            start=1,
        ):
            button = self._button(
                quick,
                label,
                command,
                variant="primary" if column == 1 else "secondary",
            )
            button.grid(row=0, column=column, padx=(0, 6))

        attention = self._card(dashboard, padx=14, pady=14)
        attention.grid(row=3, column=0, sticky="ew", pady=(12, 0))
        attention.columnconfigure(0, weight=2)
        attention.columnconfigure(1, weight=1)
        attention.rowconfigure(1, weight=1)
        tk.Label(
            attention,
            text="Needs attention",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 13, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.health_attention_tree = ttk.Treeview(
            attention,
            columns=("priority", "severity", "item", "observed", "impact"),
            show="headings",
            height=6,
            takefocus=True,
        )
        for name, width in (
            ("priority", 100),
            ("severity", 80),
            ("item", 440),
            ("observed", 170),
            ("impact", 75),
        ):
            self.health_attention_tree.heading(name, text=name.title())
            self.health_attention_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.health_attention_tree)
        self.health_attention_tree.grid(
            row=1,
            column=0,
            sticky="nsew",
            padx=(0, 12),
        )
        self.health_attention_tree.bind(
            "<<TreeviewSelect>>",
            lambda _event: self._show_selected_health_attention(),
        )
        self.health_attention_tree.bind(
            "<Return>",
            lambda _event: self._open_selected_health_attention(),
        )
        attention_detail_frame = tk.Frame(attention, bg=COLORS["panel"])
        attention_detail_frame.grid(row=1, column=1, sticky="nsew")
        attention_detail_frame.rowconfigure(0, weight=1)
        attention_detail_frame.columnconfigure(0, weight=1)
        self.health_attention_detail_var = tk.StringVar(
            value="Select a recommendation to review its evidence and safe next action."
        )
        tk.Label(
            attention_detail_frame,
            textvariable=self.health_attention_detail_var,
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            wraplength=330,
            justify="left",
            anchor="nw",
            padx=10,
            pady=10,
        ).grid(row=0, column=0, sticky="nsew")
        self.health_attention_open_button = self._button(
            attention_detail_frame,
            "Open relevant page",
            self._open_selected_health_attention,
            state="disabled",
        )
        self.health_attention_open_button.grid(
            row=1,
            column=0,
            sticky="ew",
            pady=(8, 0),
        )

        layers = tk.Frame(dashboard, bg=COLORS["bg"])
        layers.grid(row=4, column=0, sticky="ew", pady=(12, 0))
        for column in range(3):
            layers.columnconfigure(column, weight=1, uniform="defense-layers")
        self.health_layer_vars: dict[str, dict[str, tk.StringVar]] = {}
        for index, (layer_id, title) in enumerate(
            (
                ("defender", "Defender"),
                ("firewall_network", "Firewall and Network"),
                ("device_security", "Device Security"),
                ("updates_intelligence", "Updates and Intelligence"),
                ("scan_threat", "Scan and Threat Activity"),
                ("monitoring_coverage", "Monitoring Coverage"),
            )
        ):
            card = self._card(layers, padx=13, pady=11)
            card.grid(
                row=index // 3,
                column=index % 3,
                sticky="nsew",
                padx=(0 if index % 3 == 0 else 4, 0 if index % 3 == 2 else 4),
                pady=(0 if index < 3 else 8, 0),
            )
            values = {
                "state": tk.StringVar(value="Unknown"),
                "detail": tk.StringVar(value="Waiting for current evidence."),
            }
            self.health_layer_vars[layer_id] = values
            tk.Label(
                card,
                text=title,
                bg=COLORS["panel"],
                fg=COLORS["text"],
                font=("Segoe UI", 10, "bold"),
            ).grid(row=0, column=0, sticky="w")
            tk.Label(
                card,
                textvariable=values["state"],
                bg=COLORS["panel_soft"],
                fg=COLORS["text"],
                font=("Segoe UI", 8, "bold"),
                padx=7,
                pady=3,
            ).grid(row=0, column=1, sticky="e")
            tk.Label(
                card,
                textvariable=values["detail"],
                bg=COLORS["panel"],
                fg=COLORS["muted"],
                font=("Segoe UI", 8),
                wraplength=310,
                justify="left",
            ).grid(
                row=1,
                column=0,
                columnspan=2,
                sticky="w",
                pady=(6, 0),
            )

        activity_row = tk.Frame(dashboard, bg=COLORS["bg"])
        activity_row.grid(row=5, column=0, sticky="ew", pady=(12, 0))
        activity_row.columnconfigure(0, weight=1)
        activity_row.columnconfigure(1, weight=1)
        trend_card = self._card(activity_row, padx=14, pady=14)
        trend_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        tk.Label(
            trend_card,
            text="30-day score and confidence trend",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor="w")
        self.health_trend_canvas = tk.Canvas(
            trend_card,
            width=480,
            height=180,
            bg=COLORS["panel"],
            highlightthickness=0,
        )
        self.health_trend_canvas.pack(fill="both", expand=True, pady=(8, 0))
        self.health_trend_canvas.bind(
            "<Configure>",
            lambda _event: self._draw_health_trend(self.current_health_trend),
        )
        activity_card = self._card(activity_row, padx=14, pady=14)
        activity_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        activity_card.columnconfigure(0, weight=1)
        activity_card.rowconfigure(1, weight=1)
        tk.Label(
            activity_card,
            text="Recent protection activity",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.health_activity_tree = ttk.Treeview(
            activity_card,
            columns=("time", "type", "detail", "state"),
            show="headings",
            height=6,
        )
        for name, width in (
            ("time", 145),
            ("type", 110),
            ("detail", 300),
            ("state", 90),
        ):
            self.health_activity_tree.heading(name, text=name.title())
            self.health_activity_tree.column(name, width=width, stretch=True)
        self.health_activity_tree.grid(row=1, column=0, sticky="nsew")

        self.metric_vars = {
            "scanned": tk.StringVar(value="0"),
            "suspicious": tk.StringVar(value="0"),
            "quarantine": tk.StringVar(value="0"),
            "startup": tk.StringVar(value="0"),
            "processes": tk.StringVar(value="0"),
            "behavior": tk.StringVar(value="0"),
            "triage": tk.StringVar(value=str(self._open_triage_count())),
        }

        recent = self._card(dashboard, padx=16, pady=16)
        recent.grid(row=6, column=0, sticky="ew", pady=(12, 0))
        recent.columnconfigure(0, weight=1)
        recent.rowconfigure(1, weight=1)
        self.friend_summary = tk.StringVar(value="No scan has run yet.")
        self._section_title(
            recent,
            "Recent IronShield scan findings",
            self.friend_summary,
        ).grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.friend_tree = self._finding_tree(recent)
        self.friend_tree.grid(row=1, column=0, sticky="nsew")
        self.friend_tree.bind("<Double-1>", lambda _event: self.show_view("scan"))
        self._set_tree_empty(self.friend_tree, "No scan results yet", "Run Health Check or scan a folder to see findings here.")

    def _build_guide_view(self) -> None:
        frame = self._view_frame("guide")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Guided health check", tk.StringVar(value="Runs the main local checks and tracks each step.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Start", self.start_guided_health_check, variant="primary").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Generate Report", self.generate_default_reports).grid(row=0, column=2, padx=(8, 0))

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.guide_tree = ttk.Treeview(panel, columns=("step", "status", "detail"), show="headings")
        for name, width in (("step", 240), ("status", 130), ("detail", 680)):
            self.guide_tree.heading(name, text=name.title())
            self.guide_tree.column(name, width=width, stretch=True)
        self.guide_tree.grid(row=0, column=0, sticky="nsew")
        for key, step in (
            ("scan", "Scan Downloads"),
            ("startup", "Startup Audit"),
            ("process", "Process Snapshot"),
            ("behavior", "Behavior/Network Snapshot"),
            ("posture", "Windows Security Posture"),
            ("health", "Final Health Assessment"),
            ("triage", "Triage Queue Update"),
        ):
            item_id = self.guide_tree.insert("", "end", values=(step, "Pending", ""))
            self.guide_step_ids[key] = item_id

    def _build_scan_view(self) -> None:
        frame = self._view_frame("scan")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "File malware-risk scanner", tk.StringVar(value="Static scoring with exact reasons and SHA-256 hashes.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Scan Folder", self.scan_folder, variant="primary").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Scan File", self.scan_file).grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Allow Selected", self.allow_selected_finding, policy_action="allowlist").grid(row=0, column=3, padx=(8, 0))
        self._button(controls, "Quarantine Selected", self.quarantine_selected, variant="danger", policy_action="remediation").grid(row=0, column=4, padx=(8, 0))
        self._policy_notice(controls, "remediation").grid(row=1, column=0, columnspan=5, sticky="w", pady=(9, 0))
        together = tk.Frame(controls, bg=COLORS["panel"])
        together.grid(row=2, column=0, columnspan=5, sticky="ew", pady=(10, 0))
        self._button(together, "Check File with Defender", self.check_file_with_defender, variant="primary", policy_action="remediation").pack(side="left")
        self._button(together, "Last Combined Check", self.show_last_joint_check).pack(side="left", padx=8)
        self._button(together, "Windows Companion", self.open_windows_companion).pack(side="left")
        tk.Label(together, text="Defender may quarantine or remove threats using its existing settings.",
                 bg=COLORS["panel"], fg=COLORS["muted"], wraplength=370, justify="left").pack(side="left", padx=8)

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=2)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        results = self._card(body, padx=14, pady=14)
        results.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        results.columnconfigure(0, weight=1)
        results.rowconfigure(0, weight=1)
        self.findings_tree = self._finding_tree(results)
        self.findings_tree.grid(row=0, column=0, sticky="nsew")
        self.findings_tree.bind("<<TreeviewSelect>>", lambda _event: self._show_selected_finding())
        self._set_tree_empty(self.findings_tree, "No scan results yet", "Scan a file or folder to inspect risk reasons.")

        detail = self._card(body, padx=16, pady=16)
        detail.grid(row=0, column=1, sticky="nsew")
        detail.columnconfigure(0, weight=1)
        detail.rowconfigure(5, weight=1)
        self.detail_risk_var = tk.StringVar(value="No selection")
        self.detail_title_var = tk.StringVar(value="Select a finding")
        self.detail_meta_var = tk.StringVar(value="Risk reasons will appear here.")
        self.detail_hash_var = tk.StringVar(value="")
        self.detail_risk_label = tk.Label(
            detail,
            textvariable=self.detail_risk_var,
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
        )
        self.detail_risk_label.grid(row=0, column=0, sticky="w")
        tk.Label(detail, textvariable=self.detail_title_var, bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 14, "bold"), wraplength=330, justify="left").grid(
            row=1,
            column=0,
            sticky="ew",
            pady=(10, 4),
        )
        tk.Label(detail, textvariable=self.detail_meta_var, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 9), wraplength=330, justify="left").grid(
            row=2,
            column=0,
            sticky="ew",
        )
        tk.Label(detail, text="SHA-256", bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 8, "bold")).grid(row=3, column=0, sticky="w", pady=(14, 0))
        tk.Label(detail, textvariable=self.detail_hash_var, bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Consolas", 8), wraplength=330, justify="left", padx=8, pady=8).grid(
            row=4,
            column=0,
            sticky="ew",
            pady=(4, 10),
        )
        self.reason_text = tk.Text(detail, wrap="word", relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 9), padx=10, pady=10)
        self.reason_text.grid(row=5, column=0, sticky="nsew")
        reason_scroll = ttk.Scrollbar(detail, command=self.reason_text.yview)
        reason_scroll.grid(row=5, column=1, sticky="ns")
        self.reason_text.configure(yscrollcommand=reason_scroll.set)
        self.reason_text.insert("1.0", "Select a finding to see why IronShield flagged it.")
        review_actions = tk.Frame(detail, bg=COLORS["panel"])
        review_actions.grid(row=6, column=0, sticky="ew", pady=(10, 0))
        review_actions.columnconfigure(0, weight=1)
        review_actions.columnconfigure(1, weight=1)
        for row, column, label, command, variant in (
            (0, 0, "Review in Triage", self.review_selected_finding, "primary"),
            (0, 1, "Mark Benign", lambda: self.set_selected_finding_outcome("Benign"), "secondary"),
            (1, 0, "Mark Suspicious", lambda: self.set_selected_finding_outcome("Suspicious"), "secondary"),
            (1, 1, "Escalate", lambda: self.set_selected_finding_outcome("Needs Expert Review"), "secondary"),
        ):
            button = self._button(review_actions, label, command, variant=variant, state="disabled")
            button.grid(row=row, column=column, sticky="ew", padx=(0 if column == 0 else 5, 0), pady=(0 if row == 0 else 5, 0))
            self.finding_review_buttons.append(button)

    def _build_watcher_view(self) -> None:
        frame = self._view_frame("watcher")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(1, weight=1)
        self._section_title(controls, "Live folder watcher", tk.StringVar(value="Scans new or changed files while you work.")).grid(row=0, column=0, sticky="w")
        self.watch_path_var = tk.StringVar(value="")
        tk.Entry(controls, textvariable=self.watch_path_var, relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 10)).grid(
            row=0,
            column=1,
            sticky="ew",
            padx=12,
            ipady=8,
        )
        self._button(controls, "Choose", self.choose_watch_folder).grid(row=0, column=2, padx=(0, 8))
        self._button(controls, "Start", self.start_watcher, variant="primary").grid(row=0, column=3, padx=(0, 8))
        self._button(controls, "Stop", self.stop_watcher).grid(row=0, column=4)

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.watch_tree = self._finding_tree(panel)
        self.watch_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.watch_tree, "Watcher is off", "Choose a folder and start watching to see changed files.")

    def _build_startup_view(self) -> None:
        frame = self._view_frame("startup")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Startup and persistence audit", tk.StringVar(value="Read-only checks for common startup locations.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Run Audit", self.audit_startup, variant="primary").grid(row=0, column=1)

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.startup_tree = ttk.Treeview(panel, columns=("risk", "score", "name", "location", "reasons"), show="headings")
        for name, width in (("risk", 80), ("score", 70), ("name", 190), ("location", 290), ("reasons", 440)):
            self.startup_tree.heading(name, text=name.title())
            self.startup_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.startup_tree)
        self.startup_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.startup_tree, "No startup audit yet", "Run Audit to review startup entries.")

    def _build_process_view(self) -> None:
        frame = self._view_frame("processes")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Process snapshot", tk.StringVar(value="Read-only process inventory with parent and path context.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Refresh Snapshot", self.collect_processes, variant="primary").grid(row=0, column=1)

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.process_tree = ttk.Treeview(panel, columns=("risk", "score", "pid", "name", "parent", "path", "reasons"), show="headings")
        for name, width in (("risk", 80), ("score", 70), ("pid", 80), ("name", 170), ("parent", 170), ("path", 300), ("reasons", 330)):
            self.process_tree.heading(name, text=name.title())
            self.process_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.process_tree)
        self.process_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.process_tree, "No process snapshot yet", "Refresh the snapshot to inspect running processes.")

    def _build_behavior_view(self) -> None:
        frame = self._view_frame("behavior")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(
            controls,
            "Behavior and network snapshot",
            tk.StringVar(value="Read-only current process-tree and outbound endpoint context."),
        ).grid(row=0, column=0, sticky="w")
        self._button(controls, "Run Behavior Check", self.collect_behavior, variant="primary").grid(row=0, column=1)

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)
        body.rowconfigure(3, weight=0)

        behavior_panel = self._card(body, padx=14, pady=14)
        behavior_panel.grid(row=0, column=0, sticky="nsew", pady=(0, 14))
        behavior_panel.columnconfigure(0, weight=1)
        behavior_panel.rowconfigure(0, weight=1)
        self.behavior_tree = ttk.Treeview(behavior_panel, columns=("risk", "score", "category", "subject", "reasons"), show="headings")
        for name, width in (("risk", 80), ("score", 70), ("category", 150), ("subject", 300), ("reasons", 520)):
            self.behavior_tree.heading(name, text=name.title())
            self.behavior_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.behavior_tree)
        self.behavior_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.behavior_tree, "No behavior snapshot yet", "Run Behavior Check to review current process relationships.")

        network_panel = self._card(body, padx=14, pady=14)
        network_panel.grid(row=1, column=0, sticky="nsew")
        network_panel.columnconfigure(0, weight=1)
        network_panel.rowconfigure(0, weight=1)
        self.network_tree = ttk.Treeview(network_panel, columns=("risk", "score", "protocol", "remote", "process", "reasons"), show="headings")
        for name, width in (("risk", 80), ("score", 70), ("protocol", 90), ("remote", 240), ("process", 180), ("reasons", 520)):
            self.network_tree.heading(name, text=name.title())
            self.network_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.network_tree)
        self.network_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.network_tree, "No network snapshot yet", "Current outbound endpoints will appear here after a behavior check.")

        timeline_panel = self._card(body, padx=14, pady=14)
        timeline_panel.grid(row=2, column=0, sticky="nsew", pady=(14, 0))
        timeline_panel.columnconfigure(0, weight=2)
        timeline_panel.columnconfigure(1, weight=1)
        timeline_panel.rowconfigure(0, weight=1)
        self.timeline_tree = ttk.Treeview(timeline_panel, columns=("risk", "score", "time", "category", "subject", "reasons"), show="headings")
        for name, width in (("risk", 80), ("score", 70), ("time", 170), ("category", 160), ("subject", 300), ("reasons", 440)):
            self.timeline_tree.heading(name, text=name.title())
            self.timeline_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.timeline_tree)
        self.timeline_tree.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        self.timeline_tree.bind("<<TreeviewSelect>>", lambda _event: self._show_selected_behavior_event())
        self._set_tree_empty(
            self.timeline_tree,
            "No event timeline yet",
            "Optional Sysmon, Security, PowerShell, and Defender Operational entries will appear after a behavior check.",
        )

        event_detail = tk.Frame(timeline_panel, bg=COLORS["panel"])
        event_detail.grid(row=0, column=1, sticky="nsew")
        event_detail.columnconfigure(0, weight=1)
        event_detail.rowconfigure(3, weight=1)
        tk.Label(event_detail, text="Event detail", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky="w")
        review_controls = tk.Frame(event_detail, bg=COLORS["panel"])
        review_controls.grid(row=1, column=0, sticky="ew", pady=(6, 4))
        for index, status in enumerate(("Reviewed", "Benign", "Suspicious", "Needs Follow-up")):
            self._button(review_controls, status, lambda value=status: self._set_selected_behavior_event_review(value)).grid(row=0, column=index, padx=(0 if index == 0 else 5, 0))
        self.behavior_event_raw_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            event_detail,
            text="Raw message/XML",
            variable=self.behavior_event_raw_var,
            command=self._show_selected_behavior_event,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            activebackground=COLORS["panel"],
            selectcolor=COLORS["panel_soft"],
            font=("Segoe UI", 9),
        ).grid(row=2, column=0, sticky="w", pady=(0, 6))
        self.behavior_event_detail_text = tk.Text(event_detail, wrap="word", relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 9), padx=10, pady=10, height=8)
        self.behavior_event_detail_text.grid(row=3, column=0, sticky="nsew")
        self.behavior_event_detail_text.insert("1.0", "Select an event to inspect its normalized evidence and available raw context.")

        provider_panel = self._card(body, padx=14, pady=14)
        provider_panel.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        provider_panel.columnconfigure(0, weight=1)
        self.provider_tree = ttk.Treeview(provider_panel, columns=("provider", "status"), show="headings", height=5)
        for name, width in (("provider", 220), ("status", 780)):
            self.provider_tree.heading(name, text=name.title())
            self.provider_tree.column(name, width=width, stretch=True)
        self.provider_tree.grid(row=0, column=0, sticky="ew")
        self._set_tree_empty(self.provider_tree, "No provider status yet", "Provider availability will appear after a behavior check.")

    def _build_investigations_view(self) -> None:
        frame = self._view_frame("investigations")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(1, weight=1)
        self._section_title(
            controls,
            "Investigation timeline",
            tk.StringVar(value="Evidence, runs, user actions, search, and related local context."),
        ).grid(row=0, column=0, sticky="w")
        self.investigation_search_var = tk.StringVar(value="")
        search_entry = tk.Entry(
            controls,
            textvariable=self.investigation_search_var,
            relief="flat",
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 10),
        )
        search_entry.grid(row=0, column=1, sticky="ew", padx=12, ipady=8)
        search_entry.bind("<Return>", lambda _event: self._run_investigation_search())
        self._button(controls, "Search", self._run_investigation_search, variant="primary").grid(row=0, column=2, padx=(0, 8))
        self._button(controls, "Refresh", self._refresh_investigations).grid(row=0, column=3)

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=2)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=2)
        body.rowconfigure(1, weight=1)

        timeline_panel = self._card(body, padx=14, pady=14)
        timeline_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        timeline_panel.columnconfigure(0, weight=1)
        timeline_panel.rowconfigure(0, weight=1)
        self.investigation_timeline_tree = ttk.Treeview(
            timeline_panel,
            columns=("time", "kind", "risk", "score", "subject", "detail"),
            show="headings",
        )
        for name, width in (("time", 170), ("kind", 110), ("risk", 75), ("score", 65), ("subject", 300), ("detail", 380)):
            self.investigation_timeline_tree.heading(name, text=name.title())
            self.investigation_timeline_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.investigation_timeline_tree)
        self.investigation_timeline_tree.grid(row=0, column=0, sticky="nsew")
        self.investigation_timeline_tree.bind("<<TreeviewSelect>>", lambda _event: self._show_selected_investigation_entry())

        detail = self._card(body, padx=14, pady=14)
        detail.grid(row=0, column=1, sticky="nsew")
        detail.columnconfigure(0, weight=1)
        detail.rowconfigure(3, weight=1)
        detail.rowconfigure(5, weight=1)
        tk.Label(detail, text="Evidence detail", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky="w")
        investigation_review_controls = tk.Frame(detail, bg=COLORS["panel"])
        investigation_review_controls.grid(row=1, column=0, sticky="ew", pady=(6, 4))
        for index, status in enumerate(("Reviewed", "Benign", "Suspicious", "Needs Follow-up")):
            self._button(investigation_review_controls, status, lambda value=status: self._set_current_investigation_event_review(value)).grid(row=0, column=index, padx=(0 if index == 0 else 5, 0))
        self.investigation_event_raw_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            detail,
            text="Raw message/XML",
            variable=self.investigation_event_raw_var,
            command=self._refresh_current_investigation_detail,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            activebackground=COLORS["panel"],
            selectcolor=COLORS["panel_soft"],
            font=("Segoe UI", 9),
        ).grid(row=2, column=0, sticky="w", pady=(0, 6))
        self.investigation_detail_text = tk.Text(detail, wrap="word", relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 9), padx=10, pady=10)
        self.investigation_detail_text.grid(row=3, column=0, sticky="nsew", pady=(0, 12))
        tk.Label(detail, text="Related evidence", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 11, "bold")).grid(row=4, column=0, sticky="w")
        self.related_evidence_tree = ttk.Treeview(detail, columns=("relationship", "confidence", "target", "explanation"), show="headings")
        for name, width in (("relationship", 130), ("confidence", 90), ("target", 180), ("explanation", 260)):
            self.related_evidence_tree.heading(name, text=name.title())
            self.related_evidence_tree.column(name, width=width, stretch=True)
        self.related_evidence_tree.grid(row=5, column=0, sticky="nsew", pady=(6, 0))

        search_panel = self._card(body, padx=14, pady=14)
        search_panel.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(14, 0))
        search_panel.columnconfigure(0, weight=1)
        search_panel.rowconfigure(0, weight=1)
        self.investigation_search_tree = ttk.Treeview(search_panel, columns=("type", "title", "detail"), show="headings", height=7)
        for name, width in (("type", 110), ("title", 320), ("detail", 760)):
            self.investigation_search_tree.heading(name, text=name.title())
            self.investigation_search_tree.column(name, width=width, stretch=True)
        self.investigation_search_tree.grid(row=0, column=0, sticky="nsew")
        self.investigation_search_tree.bind("<<TreeviewSelect>>", lambda _event: self._show_selected_search_result())
        self._set_tree_empty(self.investigation_timeline_tree, "No investigation timeline yet", "Run a health check, scan, audit, or behavior check to create evidence.")
        self._set_tree_empty(self.investigation_search_tree, "No search yet", "Search by hash, path, process, endpoint, reason, note, case, or status.")
        self._clear_investigation_detail()

    def _build_change_diary_view(self) -> None:
        frame = self._view_frame("change_diary")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self.change_diary_summary_var = tk.StringVar(
            value="No completed comparison yet. Run Full Check twice to establish a trustworthy prior observation."
        )
        self._section_title(
            controls,
            "Security Change Diary",
            self.change_diary_summary_var,
        ).grid(row=0, column=0, sticky="w")
        self._button(
            controls,
            "Run Full Check",
            self.start_guided_health_check,
            variant="primary",
        ).grid(row=0, column=1, padx=(8, 0))

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=2)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        list_panel = self._card(body, padx=14, pady=14)
        list_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        list_panel.columnconfigure(0, weight=1)
        list_panel.rowconfigure(0, weight=1)
        self.change_diary_tree = ttk.Treeview(
            list_panel,
            columns=("category", "observed", "domain", "change", "source"),
            show="headings",
        )
        for name, width in (
            ("category", 130),
            ("observed", 170),
            ("domain", 150),
            ("change", 360),
            ("source", 260),
        ):
            self.change_diary_tree.heading(name, text=name.title())
            self.change_diary_tree.column(name, width=width, stretch=True)
        self.change_diary_tree.tag_configure("Needs Attention", foreground=COLORS["high"])
        self.change_diary_tree.tag_configure("Worth Reviewing", foreground=COLORS["medium"])
        self.change_diary_tree.tag_configure("Expected", foreground=COLORS["clean"])
        self.change_diary_tree.grid(row=0, column=0, sticky="nsew")
        self.change_diary_tree.bind(
            "<<TreeviewSelect>>",
            lambda _event: self._show_selected_change_diary_item(),
        )

        detail_panel = self._card(body, padx=14, pady=14)
        detail_panel.grid(row=0, column=1, sticky="nsew")
        detail_panel.columnconfigure(0, weight=1)
        detail_panel.rowconfigure(1, weight=1)
        tk.Label(
            detail_panel,
            text="Change evidence",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w")
        self.change_diary_detail_text = tk.Text(
            detail_panel,
            wrap="word",
            relief="flat",
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            padx=10,
            pady=10,
            state="disabled",
        )
        self.change_diary_detail_text.grid(row=1, column=0, sticky="nsew", pady=(8, 10))
        self.change_diary_action_button = self._button(
            detail_panel,
            "Select a change",
            self._open_selected_change_diary_action,
        )
        self.change_diary_action_button.grid(row=2, column=0, sticky="ew")
        self.change_diary_action_button.configure(state="disabled")

    def _build_cases_view(self) -> None:
        frame = self._view_frame("cases")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Case workspace", tk.StringVar(value="Investigation notes, attached triage items, and evidence bundles.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "New Case", self.create_case, variant="primary").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Add Triage", self.add_selected_triage_to_case).grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Save Notes", self.save_selected_case_notes).grid(row=0, column=3, padx=(8, 0))
        self._button(controls, "Export Bundle", self.export_selected_case_bundle).grid(row=0, column=4, padx=(8, 0))

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        case_panel = self._card(body, padx=14, pady=14)
        case_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        case_panel.columnconfigure(0, weight=1)
        case_panel.rowconfigure(0, weight=1)
        self.case_tree = ttk.Treeview(case_panel, columns=("status", "severity", "title", "items", "updated"), show="headings")
        for name, width in (("status", 90), ("severity", 80), ("title", 280), ("items", 70), ("updated", 170)):
            self.case_tree.heading(name, text=name.title())
            self.case_tree.column(name, width=width, stretch=True)
        self.case_tree.grid(row=0, column=0, sticky="nsew")
        self.case_tree.bind("<<TreeviewSelect>>", lambda _event: self._show_selected_case())

        detail = self._card(body, padx=14, pady=14)
        detail.grid(row=0, column=1, sticky="nsew")
        detail.columnconfigure(0, weight=1)
        detail.rowconfigure(1, weight=1)
        detail.rowconfigure(3, weight=1)
        tk.Label(detail, text="Attached triage", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 11, "bold")).grid(row=0, column=0, sticky="w")
        self.case_item_tree = ttk.Treeview(detail, columns=("status", "risk", "kind", "subject"), show="headings")
        for name, width in (("status", 90), ("risk", 70), ("kind", 90), ("subject", 360)):
            self.case_item_tree.heading(name, text=name.title())
            self.case_item_tree.column(name, width=width, stretch=True)
        self.case_item_tree.grid(row=1, column=0, sticky="nsew", pady=(6, 12))
        tk.Label(detail, text="Case notes", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 11, "bold")).grid(row=2, column=0, sticky="w")
        self.case_notes_text = tk.Text(detail, wrap="word", relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], height=8, padx=10, pady=10)
        self.case_notes_text.grid(row=3, column=0, sticky="nsew", pady=(6, 0))

    def _build_triage_view(self) -> None:
        frame = self._view_frame("triage")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Triage queue", tk.StringVar(value="Cross-feature inbox for review decisions and case handoff.")).grid(row=0, column=0, sticky="w")
        self._button(controls, "Reviewing", lambda: self.set_selected_triage_status("Reviewing")).grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Benign", lambda: self.set_selected_triage_status("Benign")).grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Suspicious", lambda: self.set_selected_triage_status("Suspicious")).grid(row=0, column=3, padx=(8, 0))
        self._button(controls, "Escalate", lambda: self.set_selected_triage_status("Needs Expert Review")).grid(row=0, column=4, padx=(8, 0))
        self._button(controls, "Open Combined Check", self.open_selected_joint_check).grid(row=1, column=0, sticky="w", pady=(8, 0))

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.triage_tree = ttk.Treeview(panel, columns=("status", "risk", "score", "kind", "title", "subject", "reasons"), show="headings")
        for name, width in (("status", 130), ("risk", 80), ("score", 70), ("kind", 90), ("title", 180), ("subject", 300), ("reasons", 360)):
            self.triage_tree.heading(name, text=name.title())
            self.triage_tree.column(name, width=width, stretch=True)
        self._tag_tree(self.triage_tree)
        self.triage_tree.grid(row=0, column=0, sticky="nsew")

    def _build_baselines_view(self) -> None:
        frame = self._view_frame("baselines")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Baselines and change history", tk.StringVar(value="Compare snapshots and checkpoint bounded NTFS file changes.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Save Baseline", self.save_current_baseline, variant="primary").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Compare Selected", self.compare_selected_baseline).grid(row=0, column=2, padx=(8, 0))
        self.usn_checkpoint_button = self._button(controls, "Checkpoint Volume", self.create_usn_checkpoint)
        self.usn_checkpoint_button.grid(row=0, column=3, padx=(8, 0))
        self.usn_read_button = self._button(controls, "Read File Changes", self.read_usn_changes)
        self.usn_read_button.grid(row=0, column=4, padx=(8, 0))

        body = tk.Frame(frame, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        body.rowconfigure(2, weight=1)

        baseline_panel = self._card(body, padx=14, pady=14)
        baseline_panel.grid(row=0, column=0, sticky="nsew", pady=(0, 14))
        baseline_panel.columnconfigure(0, weight=1)
        baseline_panel.rowconfigure(0, weight=1)
        self.baseline_tree = ttk.Treeview(baseline_panel, columns=("name", "created", "startup", "processes", "network"), show="headings")
        for name, width in (("name", 300), ("created", 170), ("startup", 90), ("processes", 90), ("network", 90)):
            self.baseline_tree.heading(name, text=name.title())
            self.baseline_tree.column(name, width=width, stretch=True)
        self.baseline_tree.grid(row=0, column=0, sticky="nsew")

        diff_panel = self._card(body, padx=14, pady=14)
        diff_panel.grid(row=1, column=0, sticky="nsew")
        diff_panel.columnconfigure(0, weight=1)
        diff_panel.rowconfigure(0, weight=1)
        self.baseline_diff_tree = ttk.Treeview(diff_panel, columns=("change", "kind", "subject"), show="headings")
        for name, width in (("change", 130), ("kind", 130), ("subject", 760)):
            self.baseline_diff_tree.heading(name, text=name.title())
            self.baseline_diff_tree.column(name, width=width, stretch=True)
        self.baseline_diff_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.baseline_diff_tree, "No baseline comparison", "Save or select a baseline, then compare current state.")

        usn_panel = self._card(body, padx=14, pady=14)
        usn_panel.grid(row=2, column=0, sticky="nsew", pady=(14, 0))
        usn_panel.columnconfigure(0, weight=1)
        usn_panel.columnconfigure(1, weight=2)
        usn_panel.rowconfigure(0, weight=1)
        self.usn_checkpoint_tree = ttk.Treeview(
            usn_panel,
            columns=("volume", "created", "journal", "cursor", "status"),
            show="headings",
            height=5,
        )
        for name, width in (("volume", 70), ("created", 165), ("journal", 150), ("cursor", 130), ("status", 90)):
            self.usn_checkpoint_tree.heading(name, text=name.title())
            self.usn_checkpoint_tree.column(name, width=width, stretch=True)
        self.usn_checkpoint_tree.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        self.usn_change_tree = ttk.Treeview(
            usn_panel,
            columns=("time", "change", "path", "confidence"),
            show="headings",
            height=5,
        )
        for name, width in (("time", 165), ("change", 120), ("path", 470), ("confidence", 90)):
            self.usn_change_tree.heading(name, text=name.title())
            self.usn_change_tree.column(name, width=width, stretch=True)
        self.usn_change_tree.grid(row=0, column=1, sticky="nsew")
        self._set_tree_empty(self.usn_checkpoint_tree, "No USN checkpoint", "Create a checkpoint for an existing NTFS journal.")
        self._set_tree_empty(self.usn_change_tree, "No file-change delta", "Read from a saved checkpoint to create timeline evidence.")

    def _build_allowlist_view(self) -> None:
        frame = self._view_frame("allowlist")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Trust and allowlist center", tk.StringVar(value="Auditable user trust decisions. Original evidence remains visible.")).grid(row=0, column=0, sticky="w")
        self._button(controls, "Allow Selected Finding", self.allow_selected_finding, variant="primary", policy_action="allowlist").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Add Hash", self.add_allowlist_hash, policy_action="allowlist").grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Add Path", self.add_allowlist_path, policy_action="allowlist").grid(row=0, column=3, padx=(8, 0))
        self._policy_notice(controls, "allowlist").grid(row=1, column=0, columnspan=4, sticky="w", pady=(9, 0))

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.allowlist_tree = ttk.Treeview(panel, columns=("kind", "value", "note", "created"), show="headings")
        for name, width in (("kind", 90), ("value", 520), ("note", 300), ("created", 170)):
            self.allowlist_tree.heading(name, text=name.title())
            self.allowlist_tree.column(name, width=width, stretch=True)
        self.allowlist_tree.grid(row=0, column=0, sticky="nsew")

    def _build_quarantine_view(self) -> None:
        frame = self._view_frame("quarantine")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Quarantine vault", tk.StringVar(value="Reversible file vault with original paths, hashes, and reasons.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Refresh", self._refresh_quarantine).grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Restore Selected", self.restore_selected, variant="primary", policy_action="remediation").grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Delete Selected", self.delete_selected_quarantine, variant="danger", policy_action="remediation").grid(row=0, column=3, padx=(8, 0))
        self._policy_notice(controls, "remediation").grid(row=1, column=0, columnspan=4, sticky="w", pady=(9, 0))

        panel = self._card(frame, padx=14, pady=14)
        panel.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        self.quarantine_tree = ttk.Treeview(panel, columns=("status", "date", "original", "sha", "reasons"), show="headings")
        for name, width in (("status", 95), ("date", 155), ("original", 390), ("sha", 190), ("reasons", 370)):
            self.quarantine_tree.heading(name, text=name.title())
            self.quarantine_tree.column(name, width=width, stretch=True)
        self.quarantine_tree.grid(row=0, column=0, sticky="nsew")
        self._set_tree_empty(self.quarantine_tree, "Vault is empty", "Quarantined files will appear here with restore and delete options.")

    def _build_reports_view(self) -> None:
        frame = self._view_frame("reports")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        controls = self._card(frame, padx=16, pady=14)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self._section_title(controls, "Report generator", tk.StringVar(value="Export the latest scan, startup, process, and behavior snapshots.")).grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(controls, "Export HTML", lambda: self.export_report("html"), variant="primary").grid(row=0, column=1, padx=(8, 0))
        self._button(controls, "Export Markdown", lambda: self.export_report("md")).grid(row=0, column=2, padx=(8, 0))
        self._button(controls, "Export JSON", lambda: self.export_report("json")).grid(row=0, column=3, padx=(8, 0))

        output = self._card(frame, padx=16, pady=16)
        output.grid(row=1, column=0, sticky="nsew", pady=(14, 0))
        output.columnconfigure(0, weight=1)
        output.rowconfigure(0, weight=1)
        self.report_text = tk.Text(output, wrap="word", relief="flat", bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 10), padx=14, pady=14)
        self.report_text.grid(row=0, column=0, sticky="nsew")
        self._set_report_message("Reports can include the latest file scan, startup audit, process snapshot, behavior/network snapshot, Defender controls, USN file-change delta, and security posture timeline.")

    def _view_frame(self, key: str) -> tk.Frame:
        frame = tk.Frame(self.content, bg=COLORS["bg"])
        frame.grid(row=0, column=0, sticky="nsew")
        self.views[key] = frame
        return frame

    def _card(self, parent: tk.Misc, padx: int = 16, pady: int = 16) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=COLORS["panel"],
            padx=padx,
            pady=pady,
            highlightthickness=1,
            highlightbackground=COLORS["line"],
            highlightcolor=COLORS["line"],
        )

    def _button(
        self,
        parent: tk.Misc,
        text: str,
        command,
        variant: str = "secondary",
        state: str = "normal",
        policy_action: str | None = None,
    ) -> tk.Button:
        palette = {
            "primary": (COLORS["accent"], COLORS["on_accent"], COLORS["accent_dark"]),
            "danger": (COLORS["danger"], "#ffffff", COLORS["danger_dark"]),
            "secondary": (COLORS["panel_soft"], COLORS["text"], COLORS["sidebar_active"]),
        }
        bg, fg, active = palette[variant]
        if policy_action == "remediation" and not self.policy.remediation_enabled:
            state = "disabled"
        elif policy_action == "allowlist" and not self.policy.allowlist_changes_enabled:
            state = "disabled"
        return tk.Button(
            parent,
            text=text,
            command=command,
            state=state,
            bg=bg,
            fg=fg,
            activebackground=active,
            activeforeground=fg,
            disabledforeground="#7f8b95",
            relief="flat",
            bd=0,
            padx=14,
            pady=8,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2" if state == "normal" else "arrow",
        )

    def _policy_notice(self, parent: tk.Misc, action: str) -> tk.Label:
        allowed = self.policy.remediation_enabled if action == "remediation" else self.policy.allowlist_changes_enabled
        if allowed:
            text = ""
            color = COLORS["muted"]
        elif action == "remediation":
            text = "Workplace audit mode: quarantine, restore, and delete actions are disabled. Review and escalate findings instead."
            color = COLORS["medium"]
        else:
            text = "Workplace audit mode: allowlist changes are disabled and must be approved by IT."
            color = COLORS["medium"]
        return tk.Label(parent, text=text, bg=COLORS["panel"], fg=color, font=("Segoe UI", 8, "bold"), justify="left")

    def _action_card(self, parent: tk.Misc, text: str, command, button_text: str = "Start") -> tk.Frame:
        frame = self._card(parent, padx=12, pady=12)
        frame.columnconfigure(0, weight=1)
        tk.Label(frame, text=text, bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 10, "bold"), wraplength=150, justify="left").grid(
            row=0,
            column=0,
            sticky="w",
        )
        self._button(frame, button_text, command, variant="secondary").grid(row=1, column=0, sticky="ew", pady=(10, 0))
        return frame

    def _compact_metric_card(
        self,
        parent: tk.Misc,
        title: str,
        value: tk.StringVar,
        subtitle: str,
        accent: str,
    ) -> tk.Frame:
        frame = self._card(parent, padx=14, pady=11)
        frame.columnconfigure(1, weight=1)
        tk.Frame(frame, bg=accent, width=5, height=48).grid(row=0, column=0, rowspan=2, sticky="ns", padx=(0, 11))
        tk.Label(frame, text=title, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 9, "bold")).grid(row=0, column=1, sticky="w")
        tk.Label(frame, textvariable=value, bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 20, "bold")).grid(row=0, column=2, rowspan=2, sticky="e", padx=(12, 0))
        tk.Label(frame, text=subtitle, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 8)).grid(row=1, column=1, sticky="w", pady=(2, 0))
        return frame

    def _open_triage_count(self) -> int:
        return sum(
            1
            for record in self.workspace.triage.values()
            if self.workspace.triage_display_status(record) in {"New", "Reviewing", "Suspicious", "Needs Expert Review", "Needs Follow-up"}
        )

    def _metric_card(self, parent: tk.Misc, title: str, value: tk.StringVar, subtitle: str) -> tk.Frame:
        frame = self._card(parent, padx=14, pady=12)
        frame.configure(width=190)
        frame.pack_propagate(False)
        tk.Label(frame, text=title, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(frame, textvariable=value, bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 24, "bold")).pack(anchor="w", pady=(2, 0))
        tk.Label(frame, text=subtitle, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 8)).pack(anchor="w")
        return frame

    def _section_title(self, parent: tk.Misc, title: str, subtitle_var: tk.StringVar) -> tk.Frame:
        frame = tk.Frame(parent, bg=COLORS["panel"])
        tk.Label(frame, text=title, bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 13, "bold")).pack(anchor="w")
        tk.Label(frame, textvariable=subtitle_var, bg=COLORS["panel"], fg=COLORS["muted"], font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 0))
        return frame

    def _finding_tree(self, parent: tk.Misc) -> ttk.Treeview:
        tree = ttk.Treeview(parent, columns=("risk", "score", "path", "reasons", "cached"), show="headings")
        for name, width in (("risk", 210), ("score", 70), ("path", 375), ("reasons", 355), ("cached", 75)):
            tree.heading(name, text="Result" if name == "risk" else name.title())
            tree.column(name, width=width, stretch=True)
        self._tag_tree(tree)
        return tree

    @staticmethod
    def _tag_tree(tree: ttk.Treeview) -> None:
        tree.tag_configure("Critical", foreground=COLORS["critical"])
        tree.tag_configure("High", foreground=COLORS["high"])
        tree.tag_configure("Medium", foreground=COLORS["medium"])
        tree.tag_configure("Low", foreground=COLORS["low"])
        tree.tag_configure("Clean", foreground=COLORS["clean"])
        tree.tag_configure("Empty", foreground=COLORS["muted"])
        tree.tag_configure("Unknown", foreground=COLORS["muted"])

    def show_view(self, key: str) -> None:
        if key not in self.views:
            return
        group = VIEW_TO_GROUP.get(key, "home")
        group_changed = group != self.current_group
        self.current_group = group
        self.group_last_views[group] = key
        if group_changed or not self.subnav_buttons:
            self._render_subnavigation(group)
        self.current_view = key
        title, subtitle = VIEW_TITLES[key]
        self.view_title_var.set(title)
        self.view_subtitle_var.set(subtitle)
        for name, button in self.nav_buttons.items():
            button.configure(bg=COLORS["sidebar_active"] if name == group else COLORS["sidebar"])
        for name, button in self.subnav_buttons.items():
            selected = name == key
            button.configure(
                bg=COLORS["accent"] if selected else COLORS["panel_soft"],
                fg=COLORS["on_accent"] if selected else COLORS["text"],
                activebackground=COLORS["accent_dark"] if selected else COLORS["sidebar_active"],
                activeforeground=COLORS["on_accent"] if selected else COLORS["text"],
            )
        self.views[key].tkraise()
        if key == "home":
            self.health_banner.grid_remove()
            self.subnav_frame.grid_remove()
        else:
            self.health_banner.grid()
            if len(PRIMARY_GROUPS[group][1]) > 1:
                self.subnav_frame.grid()

    def show_group(self, group: str) -> None:
        if group not in PRIMARY_GROUPS:
            return
        self.show_view(self.group_last_views.get(group, default_view_for_group(group)))

    def refresh_endpoint_health(self) -> None:
        if self.health_check_in_progress:
            return
        self.health_check_in_progress = True
        if hasattr(self, "health_title_var"):
            checking = health_presentation(None, self.policy)
            self.health_title_var.set(checking["title"])
            self.health_detail_var.set(checking["detail"])
            self.health_badges_var.set(checking["badges"])

        def worker() -> None:
            try:
                status = endpoint_status(self.policy)
            except Exception as exc:  # UI boundary
                status = {
                    "healthy": False,
                    "packaged": False,
                    "defender": {"status": "unavailable"},
                    "package_signature": {"status": "unavailable"},
                    "storage": {"workspace_valid": False},
                    "errors": [f"Endpoint health check failed: {exc}"],
                }
            self.ui_queue.put(("endpoint_health", status))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_endpoint_health(self, status: dict[str, object]) -> None:
        self.health_check_in_progress = False
        self.endpoint_health = status
        presentation = health_presentation(status, self.policy)
        self.health_title_var.set(presentation["title"])
        self.health_detail_var.set(presentation["detail"])
        self.health_badges_var.set(presentation["badges"])
        tone_color = {
            "healthy": COLORS["clean"],
            "attention": COLORS["danger"],
            "checking": COLORS["accent"],
        }[presentation["tone"]]
        self.health_banner.configure(highlightbackground=tone_color, highlightcolor=tone_color)
        if not bool(status.get("healthy")) and self.current_summary is None:
            self.home_outcome_title_var.set(presentation["title"])
            self.home_outcome_detail_var.set(presentation["detail"])
        log_operation("gui_endpoint_health", level="info" if status.get("healthy") else "warning", details={"healthy": status.get("healthy")})
        self.refresh_health_assessment(
            "endpoint-readiness",
            endpoint_readiness=status,
        )

    def refresh_health_assessment(
        self,
        source: str = "manual-dashboard-refresh",
        *,
        endpoint_readiness: dict[str, object] | None = None,
    ) -> None:
        if self.guided_run_active and not str(source).startswith("guided-check-final:"):
            # A Guided Check gets one final assessment after every collector has
            # settled. Intermediate refreshes would create an untrustworthy
            # comparison point whose contents depend on thread completion order.
            return
        readiness = endpoint_readiness or self.endpoint_health
        if self.health_reconcile_in_progress:
            self.pending_health_reconcile = (source, readiness)
            return
        self.health_reconcile_in_progress = True
        self.health_reconcile_source = source
        self.status_var.set("Reconciling personal security health...")

        def worker() -> None:
            try:
                result = self.health_service.reconcile(
                    source=source,
                    endpoint_readiness=readiness,
                    completed_check=str(source).startswith("guided-check-final:"),
                )
            except Exception as exc:
                self.ui_queue.put(("health_assessment_error", exc))
                return
            self.ui_queue.put(("health_assessment", result))

        threading.Thread(
            target=worker,
            daemon=True,
            name="IronShieldHealthReconciliation",
        ).start()

    def _apply_health_reconciliation(
        self,
        result: HealthReconciliationResult,
    ) -> None:
        self.health_reconcile_in_progress = False
        self.health_reconcile_source = None
        if (
            self.guided_session_id
            and result.assessment.source == f"guided-check-final:{self.guided_session_id}"
        ):
            self._complete_guided_check_with_health(result)
        self._apply_health_dashboard(result.assessment, result.trend)
        self.status_var.set(
            f"Security health refreshed: "
            f"{result.assessment.overall_score if result.assessment.overall_score is not None else 'not enough data'}"
        )
        log_operation(
            "health_assessment_reconciled",
            level=(
                "warning"
                if result.assessment.overall_score is None
                or result.assessment.overall_score < 60
                else "info"
            ),
            details={
                "assessment_id": result.assessment.assessment_id,
                "score": result.assessment.overall_score,
                "confidence": result.assessment.confidence_level,
                "persisted": result.persisted,
            },
        )
        pending = self.pending_health_reconcile
        self.pending_health_reconcile = None
        if pending is not None:
            self.after(
                1,
                lambda: self.refresh_health_assessment(
                    pending[0],
                    endpoint_readiness=pending[1],
                ),
            )

    def _health_reconciliation_error(self, error: object) -> None:
        failed_source = self.health_reconcile_source or ""
        self.health_reconcile_in_progress = False
        self.health_reconcile_source = None
        self.status_var.set(f"Security health reconciliation failed: {error}")
        log_operation(
            "health_assessment_failed",
            level="warning",
            details={"error": str(error)},
        )
        if (
            self.guided_session_id
            and failed_source == f"guided-check-final:{self.guided_session_id}"
        ):
            session_id = self.guided_session_id
            self._set_guide_step("health", "Failed", str(error))
            self.workspace.record_guided_check_step(
                session_id,
                "health",
                status="Failed",
                detail=str(error),
                comparable=False,
                fresh=False,
                failed=True,
                limitations=("Final health reconciliation failed; this session is not a trustworthy health baseline.",),
            )
            self.workspace.finalize_guided_check_session(
                session_id,
                status="Failed",
                detail=f"Final health reconciliation failed: {error}",
            )
            self.guided_run_active = False
            self.guided_finalizing = False
            self.guided_session_id = None
            self._refresh_workspace_views()
        pending = self.pending_health_reconcile
        self.pending_health_reconcile = None
        if pending is not None:
            self.after(
                1,
                lambda: self.refresh_health_assessment(
                    pending[0],
                    endpoint_readiness=pending[1],
                ),
            )

    def _apply_health_dashboard(
        self,
        assessment: HealthAssessment | None,
        trend: tuple[HealthTrendPoint, ...],
    ) -> None:
        self.current_health_assessment = assessment
        self.current_health_trend = tuple(trend)
        state = dashboard_state(assessment, trend)
        if not hasattr(self, "health_score_var"):
            return
        self.health_score_var.set(state.score_text)
        self.health_confidence_var.set(state.confidence_text)
        self.health_label_var.set(state.health_label)
        self.health_trend_var.set(state.trend_text)
        self.health_refresh_var.set(state.last_refresh_text)
        self.health_summary_var.set(state.summary_text)
        for key, value in (
            ("overall", state.daily_answer.overall_text),
            ("attention", state.daily_answer.attention_text),
            ("why", state.daily_answer.why_text),
            ("next_step", state.daily_answer.next_step_text),
            ("evidence", state.daily_answer.evidence_text),
        ):
            self.health_daily_answer_vars[key].set(value)
        self.health_daily_answer_vars["changes"].set(
            change_diary_summary_text(latest_change_diary(self.workspace))
        )
        self._draw_health_gauge(
            assessment.overall_score if assessment else None,
            assessment.confidence_percent if assessment else 0,
            low_confidence=state.low_confidence,
        )
        by_domain = {item.domain_id: item for item in state.domain_cards}
        for domain_id, variables in self.health_domain_vars.items():
            card = by_domain.get(domain_id)
            variables["score"].set(card.score_text if card else "--")
            variables["coverage"].set(card.coverage_text if card else "0% coverage")
            variables["state"].set(card.state if card else "Unknown")
            variables["deduction"].set(
                card.strongest_deduction
                if card
                else "Waiting for current evidence."
            )

        self.health_attention_tree.delete(
            *self.health_attention_tree.get_children()
        )
        self.health_attention_by_item.clear()
        self.selected_health_attention = None
        self.health_attention_open_button.configure(state="disabled")
        if not state.attention_items:
            self._set_tree_empty(
                self.health_attention_tree,
                "No known deductions need attention",
                "Coverage gaps remain visible in the defense-layer cards.",
            )
        else:
            for item in state.attention_items[:20]:
                item_id = self.health_attention_tree.insert(
                    "",
                    "end",
                    values=(
                        item.priority,
                        item.severity,
                        item.title,
                        item.observed_at,
                        item.points_text,
                    ),
                    tags=(item.severity,),
                )
                self.health_attention_by_item[item_id] = item
        self.health_attention_detail_var.set(
            "Select a recommendation to review why it matters, current evidence, "
            "the last observation, and what the next action will do."
        )

        by_layer = {item.layer_id: item for item in state.defense_layers}
        for layer_id, variables in self.health_layer_vars.items():
            layer = by_layer.get(layer_id)
            variables["state"].set(layer.state if layer else "Unknown")
            variables["detail"].set(
                layer.detail if layer else "Waiting for current evidence."
            )
        self._draw_health_trend(state.trend_points)
        self._populate_health_activity(assessment)
        update_overview(self, assessment, state, recent_protection_activity(assessment, actions=self.workspace.actions, evidence=self.workspace.evidence.values(), runs=self.workspace.runs.values()))

    def _show_health_domain(self, domain_id: str) -> None:
        assessment = self.current_health_assessment
        domain = (
            next(
                (
                    item
                    for item in assessment.domains
                    if item.domain_id == domain_id
                ),
                None,
            )
            if assessment is not None
            else None
        )
        if domain is None:
            messagebox.showinfo(
                "IronShield",
                "Collect current posture before opening domain details.",
            )
            return

        window = tk.Toplevel(self)
        window.title(f"IronShield - {domain.name}")
        window.geometry("1040x640")
        window.minsize(900, 560)
        window.configure(bg=COLORS["bg"])
        window.transient(self)
        window.columnconfigure(0, weight=1)
        window.rowconfigure(1, weight=1)

        summary = self._card(window, padx=18, pady=14)
        summary.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 10))
        summary.columnconfigure(0, weight=1)
        tk.Label(
            summary,
            text=domain.name,
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 16, "bold"),
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            summary,
            text=(
                f"{'--' if domain.score is None else domain.score}/100"
                f" | {domain.coverage_percent:.0f}% coverage"
                f" | {domain.weight_percent:.0f}% overall weight"
            ),
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9, "bold"),
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))
        tk.Label(
            summary,
            text=domain.explanation,
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 9),
            justify="left",
            wraplength=940,
        ).grid(row=2, column=0, sticky="w", pady=(6, 0))

        body = tk.Frame(window, bg=COLORS["bg"])
        body.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 16))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        signal_card = self._card(body, padx=12, pady=12)
        signal_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        signal_card.columnconfigure(0, weight=1)
        signal_card.rowconfigure(1, weight=1)
        tk.Label(
            signal_card,
            text="Health signals",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        signal_tree = ttk.Treeview(
            signal_card,
            columns=("control", "state", "contribution", "observed"),
            show="headings",
            takefocus=True,
        )
        for column, title, width in (
            ("control", "Control", 250),
            ("state", "State", 110),
            ("contribution", "Score", 90),
            ("observed", "Observed", 175),
        ):
            signal_tree.heading(column, text=title)
            signal_tree.column(column, width=width, stretch=True)
        self._tag_tree(signal_tree)
        signal_tree.grid(row=1, column=0, sticky="nsew")
        signal_scroll = ttk.Scrollbar(
            signal_card,
            orient="vertical",
            command=signal_tree.yview,
        )
        signal_scroll.grid(row=1, column=1, sticky="ns")
        signal_tree.configure(yscrollcommand=signal_scroll.set)

        detail_card = self._card(body, padx=14, pady=12)
        detail_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        detail_card.columnconfigure(0, weight=1)
        detail_card.rowconfigure(1, weight=1)
        tk.Label(
            detail_card,
            text="Evidence and recommendation",
            bg=COLORS["panel"],
            fg=COLORS["text"],
            font=("Segoe UI", 11, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        detail_text = tk.Text(
            detail_card,
            wrap="word",
            relief="flat",
            bg=COLORS["panel_soft"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            padx=10,
            pady=10,
            takefocus=True,
        )
        detail_text.grid(row=1, column=0, sticky="nsew")
        selected_action = {"action_id": ""}

        def open_selected_action() -> None:
            action_id = selected_action["action_id"]
            if action_id:
                self._open_health_action(action_id)

        action_button = self._button(
            detail_card,
            "No Windows action for this signal",
            open_selected_action,
            state="disabled",
        )
        action_button.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        signal_by_item: dict[str, HealthSignal] = {}

        def show_signal(signal: HealthSignal) -> None:
            opening = (
                "Opens the allowlisted Windows Security or Settings page. "
                "IronShield will not change the setting."
                if signal.action_id
                else "Keeps the next step inside the existing IronShield workflow."
            )
            detail = "\n\n".join(
                (
                    f"Why this matters\n{signal.why_this_matters}",
                    f"Current evidence\n{signal.evidence}",
                    f"Last observation\n{signal.observed_at or 'Not available'}",
                    (
                        f"State and score\n{signal.state}; "
                        f"{signal.score_contribution:g} of {signal.weight:g} "
                        "domain points"
                    ),
                    f"Recommended action\n{signal.recommended_action}",
                    f"What opening the Windows page will do\n{opening}",
                )
            )
            detail_text.configure(state="normal")
            detail_text.delete("1.0", "end")
            detail_text.insert("1.0", detail)
            detail_text.configure(state="disabled")
            selected_action["action_id"] = signal.action_id
            action_button.configure(
                text=(
                    "Open relevant Windows page"
                    if signal.action_id
                    else "No Windows action for this signal"
                ),
                state="normal" if signal.action_id else "disabled",
            )

        def selection_changed(_event: object | None = None) -> None:
            selection = signal_tree.selection()
            signal = signal_by_item.get(selection[0]) if selection else None
            if signal is not None:
                show_signal(signal)

        ordered_signals = sorted(
            domain.signals,
            key=lambda item: (
                0
                if item.known and item.state != "Healthy"
                else 1
                if not item.known
                else 2,
                item.name.casefold(),
            ),
        )
        for signal in ordered_signals:
            item_id = signal_tree.insert(
                "",
                "end",
                values=(
                    signal.name,
                    signal.state,
                    (
                        f"{signal.score_contribution:g}/{signal.weight:g}"
                        if signal.known
                        else "--"
                    ),
                    signal.observed_at or "Not available",
                ),
                tags=(signal.severity,),
            )
            signal_by_item[item_id] = signal
        signal_tree.bind("<<TreeviewSelect>>", selection_changed)
        window.bind("<Escape>", lambda _event: window.destroy())
        if ordered_signals:
            first = signal_tree.get_children()[0]
            signal_tree.selection_set(first)
            signal_tree.focus(first)
            show_signal(signal_by_item[first])
        signal_tree.focus_set()

    def _draw_health_gauge(
        self,
        score: int | None,
        confidence: float,
        *,
        low_confidence: bool,
    ) -> None:
        canvas = self.health_gauge_canvas
        canvas.delete("all")
        canvas.create_arc(
            22,
            10,
            148,
            136,
            start=135,
            extent=270,
            style="arc",
            outline=COLORS["line"],
            width=13,
        )
        if score is not None:
            color = (
                COLORS["clean"]
                if score >= 75
                else COLORS["medium"]
                if score >= 50
                else COLORS["high"]
            )
            canvas.create_arc(
                22,
                10,
                148,
                136,
                start=135,
                extent=270 * score / 100,
                style="arc",
                outline=color,
                width=13,
            )
        canvas.create_text(
            85,
            66,
            text="--" if score is None else str(score),
            fill=COLORS["text"],
            font=("Segoe UI", 28, "bold"),
        )
        canvas.create_text(
            85,
            94,
            text="overall score",
            fill=COLORS["muted"],
            font=("Segoe UI", 8, "bold"),
        )
        canvas.create_text(
            85,
            124,
            text=(
                f"{confidence:.0f}% coverage"
                + (" · LOW" if low_confidence else "")
            ),
            fill=COLORS["medium"] if low_confidence else COLORS["muted"],
            font=("Segoe UI", 8, "bold"),
        )

    def _draw_health_trend(
        self,
        points: tuple[HealthTrendPoint, ...],
    ) -> None:
        canvas = self.health_trend_canvas
        canvas.delete("all")
        width = max(420, canvas.winfo_width())
        height = max(170, canvas.winfo_height())
        left, top, right, bottom = 38, 15, width - 16, height - 28
        for value in (0, 50, 100):
            y = bottom - (value / 100) * (bottom - top)
            canvas.create_line(
                left,
                y,
                right,
                y,
                fill=COLORS["line"],
                dash=(2, 4),
            )
            canvas.create_text(
                left - 6,
                y,
                text=str(value),
                anchor="e",
                fill=COLORS["muted"],
                font=("Segoe UI", 7),
            )
        usable = tuple(points)
        if not usable:
            canvas.create_text(
                (left + right) / 2,
                (top + bottom) / 2,
                text="No 30-day health trend yet",
                fill=COLORS["muted"],
                font=("Segoe UI", 10, "bold"),
            )
            return
        step = (right - left) / max(1, len(usable) - 1)
        score_values, confidence_values = trend_chart_series(usable)
        score_segments: list[list[float]] = []
        current_score_segment: list[float] = []
        score_points: list[tuple[float, float]] = []
        confidence_coordinates: list[float] = []
        for index, (point, score_value, confidence_value) in enumerate(
            zip(usable, score_values, confidence_values)
        ):
            x = left + index * step
            confidence_y = bottom - (confidence_value / 100) * (bottom - top)
            confidence_coordinates.extend((x, confidence_y))
            if score_value is None:
                if current_score_segment:
                    score_segments.append(current_score_segment)
                    current_score_segment = []
                continue
            score_y = bottom - (float(score_value) / 100) * (bottom - top)
            current_score_segment.extend((x, score_y))
            score_points.append((x, score_y))
        if current_score_segment:
            score_segments.append(current_score_segment)
        for segment in score_segments:
            if len(segment) >= 4:
                canvas.create_line(
                    *segment,
                    fill=COLORS["accent"],
                    width=3,
                    smooth=True,
                )
        if len(confidence_coordinates) >= 4:
            canvas.create_line(
                *confidence_coordinates,
                fill=COLORS["medium"],
                width=2,
                dash=(5, 3),
                smooth=True,
            )
        for x, score_y in score_points:
            canvas.create_oval(
                x - 3,
                score_y - 3,
                x + 3,
                score_y + 3,
                fill=COLORS["accent"],
                outline=COLORS["accent"],
            )
        for index, point in enumerate(usable):
            x = left + index * step
            confidence_y = confidence_coordinates[index * 2 + 1]
            canvas.create_oval(
                x - 2,
                confidence_y - 2,
                x + 2,
                confidence_y + 2,
                fill=COLORS["medium"],
                outline=COLORS["medium"],
            )
        if not score_points:
            canvas.create_text(
                (left + right) / 2,
                top + 10,
                text="Score unavailable; confidence trend shown",
                fill=COLORS["muted"],
                font=("Segoe UI", 8, "bold"),
            )
        canvas.create_text(
            left,
            height - 9,
            text=f"Score —  {usable[0].date}",
            anchor="w",
            fill=COLORS["accent"],
            font=("Segoe UI", 7, "bold"),
        )
        canvas.create_text(
            right,
            height - 9,
            text=f"Confidence - -  {usable[-1].date}",
            anchor="e",
            fill=COLORS["medium"],
            font=("Segoe UI", 7, "bold"),
        )

    def _populate_health_activity(
        self,
        assessment: HealthAssessment | None,
    ) -> None:
        tree = self.health_activity_tree
        tree.delete(*tree.get_children())
        rows = recent_protection_activity(
            assessment,
            actions=self.workspace.actions,
            evidence=self.workspace.evidence.values(),
            runs=self.workspace.runs.values(),
        )
        for item in rows:
            tree.insert(
                "",
                "end",
                values=(
                    item.timestamp,
                    item.kind,
                    item.detail[:180],
                    item.status,
                ),
                tags=(item.status,),
            )
        if not rows:
            self._set_tree_empty(
                tree,
                "No recent protection activity",
                "Posture changes and review actions will appear here.",
            )

    def _show_selected_health_attention(self) -> None:
        selected = self.health_attention_tree.selection()
        item = (
            self.health_attention_by_item.get(selected[0])
            if selected
            else None
        )
        self.selected_health_attention = item
        if item is None:
            self.health_attention_open_button.configure(state="disabled")
            return
        self.health_attention_detail_var.set(item.detail)
        self.health_attention_open_button.configure(
            text=(
                "Open relevant Windows page"
                if item.action_id
                else "Review findings"
            ),
            state="normal",
        )

    def _open_selected_health_attention(self) -> None:
        item = self.selected_health_attention
        if item is None:
            return
        if item.action_id:
            self._open_health_action(item.action_id)
        else:
            self.show_view("triage")

    def _open_health_action(self, action_id: str) -> None:
        try:
            result = open_windows_settings(action_id)
        except ValueError as exc:
            messagebox.showwarning("IronShield", str(exc))
            return
        log_operation(
            "windows_settings_action",
            details={
                "action_id": action_id,
                "opened": result.opened,
                "error": result.error,
            },
        )
        if not result.opened:
            messagebox.showinfo(
                "IronShield",
                f"IronShield could not open that Windows page.\n\n"
                f"{result.instruction}\n\n{result.error}".strip(),
            )

    def _show_first_run_onboarding(self) -> None:
        if not self.policy.managed or self.onboarding_window is not None:
            return
        marker = app_data_dir() / "onboarding.json"
        try:
            payload = json.loads(marker.read_text(encoding="utf-8"))
            if payload.get("schema") == "ironshield.onboarding.v1" and payload.get("completed") is True:
                return
        except (OSError, json.JSONDecodeError):
            pass
        window = tk.Toplevel(self)
        self.onboarding_window = window
        window.title("Welcome to IronShield")
        window.geometry("660x430")
        window.minsize(600, 390)
        window.configure(bg=COLORS["bg"])
        window.transient(self)
        panel = self._card(window, padx=26, pady=24)
        panel.pack(fill="both", expand=True, padx=22, pady=22)
        panel.columnconfigure(0, weight=1)
        tk.Label(panel, text="Welcome to workplace audit mode", bg=COLORS["panel"], fg=COLORS["text"], font=("Segoe UI", 20, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(
            panel,
            text="IronShield adds local, explainable security review without replacing Microsoft Defender.",
            bg=COLORS["panel"],
            fg=COLORS["muted"],
            font=("Segoe UI", 10),
            wraplength=560,
            justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(6, 18))
        steps = (
            ("1", "Defender stays active", "IronShield verifies the existing antivirus and does not register as the primary provider."),
            ("2", "Review before action", "Audit policy prevents quarantine, deletion, restore, and allowlist changes during the pilot."),
            ("3", "Evidence remains local", "Hashes, paths, rule evidence, and outcomes stay on this endpoint unless IT exports a case bundle."),
        )
        for row, (number, title, detail) in enumerate(steps, start=2):
            item = tk.Frame(panel, bg=COLORS["panel_soft"], padx=12, pady=10)
            item.grid(row=row, column=0, sticky="ew", pady=(0, 8))
            tk.Label(item, text=number, bg=COLORS["accent"], fg="#ffffff", font=("Segoe UI", 9, "bold"), width=3, pady=4).pack(side="left", padx=(0, 10))
            copy = tk.Frame(item, bg=COLORS["panel_soft"])
            copy.pack(side="left", fill="x", expand=True)
            tk.Label(copy, text=title, bg=COLORS["panel_soft"], fg=COLORS["text"], font=("Segoe UI", 10, "bold")).pack(anchor="w")
            tk.Label(copy, text=detail, bg=COLORS["panel_soft"], fg=COLORS["muted"], font=("Segoe UI", 8), wraplength=490, justify="left").pack(anchor="w", pady=(2, 0))
        actions = tk.Frame(panel, bg=COLORS["panel"])
        actions.grid(row=5, column=0, sticky="e", pady=(14, 0))
        self._button(actions, "Explore First", lambda: self._complete_onboarding(False)).pack(side="left", padx=(0, 8))
        self._button(actions, "Run Security Check", lambda: self._complete_onboarding(True), variant="primary").pack(side="left")
        window.protocol("WM_DELETE_WINDOW", lambda: self._complete_onboarding(False))
        window.focus_set()

    def _complete_onboarding(self, start_check: bool) -> None:
        marker = app_data_dir() / "onboarding.json"
        safe_write_text(marker, json.dumps({"schema": "ironshield.onboarding.v1", "completed": True}, indent=2))
        if self.onboarding_window is not None:
            try:
                self.onboarding_window.destroy()
            except tk.TclError:
                pass
            self.onboarding_window = None
        log_operation("onboarding_completed", details={"started_guided_check": start_check})
        if start_check:
            self.start_guided_health_check()

    def scan_downloads(self, scan_scope: str = "downloads") -> None:
        downloads = Path.home() / "Downloads"
        self._run_scan(
            [downloads],
            recursive=True,
            scan_scope=scan_scope,
        )

    def scan_usb(self) -> None:
        drives = list_removable_drives()
        if len(drives) == 1:
            self._run_scan([drives[0]], recursive=True, scan_scope="usb")
            return
        if len(drives) > 1:
            choice = filedialog.askdirectory(title="Choose USB drive or folder", initialdir=str(drives[0]))
        else:
            choice = filedialog.askdirectory(title="Choose USB drive or folder")
        if choice:
            self._run_scan([Path(choice)], recursive=True, scan_scope="usb")

    def scan_folder(self) -> None:
        path = filedialog.askdirectory(title="Choose folder to scan")
        if path:
            self._run_scan([Path(path)], recursive=True, scan_scope="folder")

    def scan_file(self) -> None:
        path = filedialog.askopenfilename(title="Choose file to scan")
        if path:
            self._run_scan([Path(path)], recursive=False, scan_scope="file")

    def check_file_with_defender(self) -> None:
        if not self._policy_allows("remediation"):
            return
        if self.scan_in_progress or self.guided_run_active:
            messagebox.showinfo("IronShield", "Wait for the current scan or Guided Check to finish.")
            return
        path = filedialog.askopenfilename(title="Check one file with IronShield and Microsoft Defender")
        if not path:
            return
        self.scan_in_progress = True
        self.joint_scan_in_progress = True
        self.scan_cancel_event = threading.Event()
        self.scan_session_card.grid()
        self.cancel_scan_button.configure(state="normal")
        self.progress_var.set(0)
        self.progress_text_var.set("Starting combined check")
        self.progress_detail_var.set(path)
        self._set_busy("Checking file with IronShield and Defender")
        def worker():
            try:
                result = run_joint_check(Path(path), self.policy, cancel=self.scan_cancel_event,
                                         progress=lambda message: self.ui_queue.put(("joint_progress", message)))
                try:
                    saved = save_joint_result(result, app_data_dir(), self.policy.detailed_evidence_retention_days)
                    result["saved_report"] = str(saved)
                except (OSError, ValueError) as exc:
                    result["save_error"] = str(exc)
                self.ui_queue.put(("joint_complete", result))
            except Exception as exc:
                self.ui_queue.put(("joint_error", exc))
        threading.Thread(target=worker, daemon=True).start()

    def _joint_complete(self, result: dict) -> None:
        self.scan_in_progress = False
        self.joint_scan_in_progress = False
        self.scan_cancel_event = None
        self.cancel_scan_button.configure(state="disabled")
        self.progress_var.set(100)
        self.progress_text_var.set(result["summary"])
        self.progress_detail_var.set(result["next_step"])
        self.status_var.set(result["summary"])
        try:
            if not result.get("save_error"):
                ingest_joint_check(self.workspace, result)
                self._refresh_workspace_views()
                self.refresh_health_assessment("combined-check-evidence")
        except OSError as exc:
            result["save_error"] = result.get("save_error", "") + " Review could not be saved: " + str(exc)
        self.show_view("scan")
        self._show_joint_result(result)

    def refresh_combined_check(self, check_id: str) -> None:
        if self.scan_in_progress or self.guided_run_active:
            messagebox.showinfo("IronShield", "Wait for the current scan or Guided Check to finish.")
            return
        try:
            original = load_joint_check(app_data_dir(), check_id, self.policy.detailed_evidence_retention_days)
        except (OSError, ValueError):
            messagebox.showerror("IronShield", "The saved check is unavailable or outside the evidence retention period.")
            return
        self.scan_in_progress = self.joint_scan_in_progress = True
        self.scan_cancel_event = threading.Event()
        self.scan_session_card.grid()
        self.cancel_scan_button.configure(state="normal")
        self.progress_var.set(0)
        self.progress_text_var.set("Refreshing Defender evidence; no new scan")
        self.progress_detail_var.set(original["path"])
        self._set_busy("Refreshing Defender evidence")
        def worker():
            try:
                result = refresh_joint_check(original, self.policy, cancel=self.scan_cancel_event,
                    progress=lambda message: self.ui_queue.put(("joint_progress", message)))
                try:
                    result["saved_report"] = str(save_joint_result(result, app_data_dir(), self.policy.detailed_evidence_retention_days))
                except (OSError, ValueError) as exc:
                    result["save_error"] = str(exc)
                self.ui_queue.put(("joint_complete", result))
            except Exception as exc:
                self.ui_queue.put(("joint_error", exc))
        threading.Thread(target=worker, daemon=True).start()

    def open_selected_joint_check(self) -> None:
        selected = self.triage_tree.selection()
        record = self.triage_by_id.get(selected[0]) if selected else None
        if record:
            for evidence_id in reversed(record.evidence_ids):
                evidence = self.workspace.evidence.get(evidence_id)
                if evidence and evidence.metadata.get("check_id"):
                    try:
                        result = load_joint_check(app_data_dir(), evidence.metadata["check_id"], self.policy.detailed_evidence_retention_days)
                        self._show_joint_result(result)
                    except (OSError, ValueError):
                        messagebox.showinfo("IronShield", "The combined report is unavailable or outside the evidence retention period. Retained Review evidence is still available in cases.")
                    return
        messagebox.showinfo("IronShield", "Select a Review item linked to a combined file check.")

    def open_windows_companion(self) -> None:
        from .windows_companion_ui import WindowsCompanionWindow
        window = getattr(self, "windows_companion_window", None)
        if window is not None and window.winfo_exists():
            window.lift()
            return
        self.windows_companion_window = WindowsCompanionWindow(self)

    def show_last_joint_check(self) -> None:
        try:
            result = load_latest_joint(app_data_dir(), self.policy.detailed_evidence_retention_days)
            self._show_joint_result(result)
        except (OSError, ValueError, KeyError, TypeError):
            messagebox.showinfo("IronShield", "No readable combined check has been saved yet.")

    def _show_joint_result(self, result: dict) -> None:
        text = joint_result_text(result)
        if result.get("save_error"):
            text += "\n\nReport could not be saved: " + result["save_error"]
        window = tk.Toplevel(self)
        window.title("IronShield + Microsoft Defender — Combined File Check")
        window.geometry("850x620")
        window.minsize(600, 400)
        body = tk.Text(window, wrap="word", padx=18, pady=18, font=("Segoe UI", 10))
        scroll = ttk.Scrollbar(window, command=body.yview)
        body.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        actions = tk.Frame(window)
        actions.pack(side="bottom", fill="x", padx=12, pady=10)
        body.pack(fill="both", expand=True)
        body.insert("1.0", text)
        body.tag_configure("title", font=("Segoe UI", 14, "bold"))
        body.tag_add("title", "1.0", "1.end")
        body.tag_configure("section", font=("Segoe UI", 11, "bold"), foreground=COLORS["text"])
        body.tag_configure("attention", foreground=COLORS["medium"])
        for heading in ("IRONSHIELD", "MICROSOFT DEFENDER"):
            position = body.search(heading, "2.0", stopindex="end")
            if position:
                body.tag_add("section", position, f"{position} lineend")
        position = body.search("Real-time protection was reported OFF", "1.0", stopindex="end")
        if position:
            body.tag_add("attention", position, f"{position} lineend")
        body.configure(state="disabled")
        def export():
            target = filedialog.asksaveasfilename(parent=window, title="Save combined result", defaultextension=".json", filetypes=[("JSON report", "*.json")])
            if target:
                if (Path(target).resolve() == Path(result["path"]).resolve()
                        or Path(target).resolve().is_relative_to((app_data_dir() / "joint-checks").resolve())):
                    messagebox.showerror("IronShield", "The report must not overwrite the scanned file or internal evidence.", parent=window)
                    return
                try:
                    validate_output(Path(target), [result["path"]], protected_root=app_data_dir())
                    exported = redact(result) if self.policy.redact_sensitive_exports else result
                    safe_write_text(Path(target), json.dumps(exported, indent=2))
                except (OSError, ValueError) as exc:
                    messagebox.showerror("IronShield", str(exc), parent=window)
        def security():
            import os
            try:
                os.startfile("windowsdefender:")
            except OSError as exc:
                messagebox.showerror("IronShield", str(exc), parent=window)
        followups = tk.Frame(actions)
        followups.pack(side="bottom", fill="x", pady=(8, 0))
        self._button(actions, "Open Windows Security", security, variant="primary").pack(side="left")
        self._button(actions, "Save Result", export).pack(side="left", padx=8)
        self._button(followups, "Refresh Defender Result", lambda: self.refresh_combined_check(result["id"])).pack(side="left")
        self._button(followups, "Review", lambda: (window.destroy(), self.show_view("triage"))).pack(side="left", padx=8)
        self._button(actions, "Close", window.destroy).pack(side="right")

    def run_health_check(self) -> None:
        self.start_guided_health_check()

    def start_guided_health_check(self) -> None:
        if self.guided_run_active:
            self.status_var.set("A Guided Check is already running")
            self.show_view("guide")
            return
        if self.scan_in_progress or self.posture_views.collecting:
            messagebox.showinfo(
                "IronShield",
                "Wait for the current scan or posture collection to finish before starting Full Check.",
            )
            return
        session = self.workspace.start_guided_check_session()
        self.guided_run_active = True
        self.guided_session_id = session.id
        self.guided_finalizing = False
        self.guided_pending_steps = {"scan", "startup", "process", "behavior", "posture"}
        self.show_view("guide")
        for key in ("scan", "startup", "process", "behavior", "posture", "health", "triage"):
            self._set_guide_step(key, "Pending", "")
        self._set_guide_step("scan", "Running", str(Path.home() / "Downloads"))
        self._set_guide_step("startup", "Running", "Checking startup persistence")
        self._set_guide_step("process", "Running", "Collecting process snapshot")
        self._set_guide_step("behavior", "Running", "Collecting behavior and network context")
        self._set_guide_step("posture", "Running", "Collecting current read-only Windows protection and maintenance state")
        self.scan_downloads(scan_scope="guided_check")
        self.audit_startup(select_view=False)
        self.collect_processes(select_view=False)
        self.collect_behavior(select_view=False)
        if not self.posture_views.collect_now(False):
            self._record_guided_step_outcome(
                "posture",
                status="Unavailable",
                detail="A fresh posture collection could not be started.",
                comparable=False,
                fresh=False,
                failed=True,
                limitations=(
                    "Guided Check did not obtain a fresh posture snapshot; existing posture state is not used as a current comparison.",
                ),
            )

    def _set_guide_step(self, key: str, status: str, detail: str) -> None:
        if not hasattr(self, "guide_tree"):
            return
        item_id = self.guide_step_ids.get(key)
        if item_id:
            values = list(self.guide_tree.item(item_id, "values"))
            step = values[0] if values else key
            self.guide_tree.item(item_id, values=(step, status, detail))

    def _finish_guide_step(self, key: str) -> None:
        if key in self.guided_pending_steps:
            self.guided_pending_steps.remove(key)
        if self.guided_run_active and not self.guided_pending_steps:
            self._begin_guided_final_reconciliation()

    def _record_guided_step_outcome(
        self,
        key: str,
        *,
        status: str,
        detail: str,
        comparable: bool,
        fresh: bool,
        failed: bool = False,
        stale: bool = False,
        limitations: tuple[str, ...] = (),
        child_kind: str | None = None,
        references: dict[str, object] | None = None,
    ) -> None:
        session_id = self.guided_session_id
        if not self.guided_run_active or not session_id or key not in self.guided_pending_steps:
            return
        child_runs = self.workspace.child_runs(session_id, child_kind) if child_kind else []
        provider_outcomes = [
            provider.to_dict()
            for run in child_runs
            for provider in run.provider_statuses
        ]
        permission_limited = any(
            "permission" in str(value.get("status", "")).casefold()
            or "access denied" in str(value.get("detail", "")).casefold()
            for value in provider_outcomes
        )
        self.workspace.record_guided_check_step(
            session_id,
            key,
            status=status,
            detail=detail,
            observed_at=(child_runs[-1].finished_at if child_runs else None),
            child_run_ids=tuple(run.id for run in child_runs),
            provider_outcomes=tuple(provider_outcomes),
            comparable=comparable,
            fresh=fresh,
            failed=failed,
            stale=stale,
            permission_limited=permission_limited,
            limitations=limitations,
            references=dict(references or {}),
        )
        self._set_guide_step(key, status, detail)
        self._finish_guide_step(key)

    def _begin_guided_final_reconciliation(self) -> None:
        if not self.guided_run_active or not self.guided_session_id or self.guided_finalizing:
            return
        self.guided_finalizing = True
        session = self.workspace.runs.get(self.guided_session_id)
        if session is not None:
            session.status = "Reconciling"
            self.workspace.save()
        self._set_guide_step("health", "Running", "Reconciling the completed check into one health assessment")
        self.refresh_health_assessment(f"guided-check-final:{self.guided_session_id}")

    def _complete_guided_check_with_health(
        self,
        result: HealthReconciliationResult,
    ) -> None:
        session_id = self.guided_session_id
        if not session_id:
            return
        session = self.workspace.runs.get(session_id)
        if session is None:
            return
        durable_assessment = result.history_assessment or result.assessment
        try:
            HealthAssessment.from_dict(result.assessment.to_dict())
            health_comparable = True
            health_limitations: tuple[str, ...] = ()
        except ValueError as exc:
            health_comparable = False
            health_limitations = (f"The final health assessment failed immutable validation: {exc}",)
        self.workspace.record_guided_check_step(
            session_id,
            "health",
            status="Completed" if health_comparable else "Failed",
            detail=(
                f"Assessment {result.assessment.assessment_id[:12]} with "
                f"{result.assessment.confidence_percent:.0f}% weighted coverage."
            ),
            observed_at=result.assessment.observed_at,
            comparable=health_comparable,
            fresh=True,
            failed=not health_comparable,
            limitations=health_limitations,
            references={
                "assessment_id": durable_assessment.assessment_id,
                "live_assessment_id": result.assessment.assessment_id,
                "source_state_hash": result.assessment.source_state_hash,
            },
        )
        self._set_guide_step(
            "health",
            "Done" if health_comparable else "Failed",
            f"{result.assessment.confidence_percent:.0f}% weighted coverage; immutable assessment recorded",
        )

        previous_session = self._previous_comparable_guided_session(session_id, "health")
        previous_assessment = None
        if previous_session is not None:
            previous_assessment = self.health_storage.get(
                str(previous_session.metadata.get("health_assessment_id", ""))
            )

        posture_changes: tuple[object, ...] = ()
        posture_limitation = ""
        if previous_session is not None:
            current_posture_id = str(session.metadata.get("posture_snapshot_id", ""))
            previous_posture_id = str(previous_session.metadata.get("posture_snapshot_id", ""))
            current_posture_ok = self._guided_domain_comparable(session, "posture")
            previous_posture_ok = self._guided_domain_comparable(previous_session, "posture")
            if current_posture_id and previous_posture_id and current_posture_ok and previous_posture_ok:
                try:
                    older = self.posture_storage.load_snapshot(previous_posture_id)
                    newer = self.posture_storage.load_snapshot(current_posture_id)
                    older_machine = getattr(getattr(older, "machine", None), "machine_id_hash", "")
                    newer_machine = getattr(getattr(newer, "machine", None), "machine_id_hash", "")
                    if older_machine and newer_machine and older_machine != newer_machine:
                        posture_limitation = "Posture snapshots belong to different machine identities and were not compared."
                    else:
                        posture_changes = tuple(
                            self.posture_storage.compare_snapshots(previous_posture_id, current_posture_id)
                        )
                except Exception as exc:
                    posture_limitation = f"Posture snapshots could not be compared safely: {exc}"

        diary_run_id = ""
        completion_detail = ""
        try:
            diary = build_change_diary(
                current=result.assessment,
                current_session=session,
                previous=previous_assessment,
                previous_session=previous_session if previous_assessment is not None else None,
                posture_changes=posture_changes,
            )
            if posture_limitation:
                diary = ChangeDiary(
                    diary_id=diary.diary_id,
                    current_session_id=diary.current_session_id,
                    current_assessment_id=diary.current_assessment_id,
                    current_observed_at=diary.current_observed_at,
                    baseline_session_id=diary.baseline_session_id,
                    baseline_assessment_id=diary.baseline_assessment_id,
                    baseline_observed_at=diary.baseline_observed_at,
                    generated_at=diary.generated_at,
                    items=diary.items,
                    comparison_limitations=diary.comparison_limitations + (posture_limitation,),
                )
            diary_run_id = project_change_diary(self.workspace, diary).id
        except Exception as exc:
            completion_detail = f"Change Diary projection failed: {exc}"
            log_operation(
                "change_diary_projection_failed",
                level="warning",
                details={"session_id": session_id, "error": str(exc)},
            )

        steps = session.metadata.get("steps", {}) if isinstance(session.metadata, dict) else {}
        failed_steps = [
            key
            for key, value in steps.items()
            if isinstance(value, dict) and bool(value.get("failed"))
        ] if isinstance(steps, dict) else []
        final_status = "Partial" if failed_steps or not health_comparable else "Completed"
        previous_id = previous_assessment.assessment_id if previous_assessment is not None else ""
        self.workspace.finalize_guided_check_session(
            session_id,
            status=final_status,
            health_assessment_id=durable_assessment.assessment_id,
            live_health_assessment_id=result.assessment.assessment_id,
            previous_health_assessment_id=previous_id,
            diary_run_id=diary_run_id,
            detail=completion_detail or "All Guided Check collectors settled and final health reconciliation completed.",
        )
        self.guided_run_active = False
        self.guided_finalizing = False
        self.guided_session_id = None
        self._refresh_workspace_views()
        log_operation(
            "guided_check_completed",
            level="warning" if final_status == "Partial" else "info",
            details={
                "session_id": session_id,
                "status": final_status,
                "failed_steps": failed_steps,
                "assessment_id": durable_assessment.assessment_id,
                "change_diary_run_id": diary_run_id,
            },
        )

    def _previous_comparable_guided_session(
        self,
        current_session_id: str,
        domain: str,
    ) -> CollectionRun | None:
        current = self.workspace.runs.get(current_session_id)
        candidates = [
            run
            for run in self.workspace.runs.values()
            if run.id != current_session_id
            and run.kind == "guided_check"
            and run.status in {"Completed", "Partial"}
            and isinstance(run.metadata, dict)
            and run.metadata.get("schema") == "ironshield.guided-check.v1"
            and self._guided_session_is_trustworthy(run)
            and self._guided_domain_comparable(run, domain)
            and str(run.metadata.get("health_assessment_id", ""))
            and (current is None or (run.finished_at or run.started_at) <= current.started_at)
        ]
        return max(candidates, key=lambda run: run.finished_at or run.started_at) if candidates else None

    @staticmethod
    def _guided_domain_comparable(session: CollectionRun, domain: str) -> bool:
        metadata = session.metadata if isinstance(session.metadata, dict) else {}
        values = metadata.get("domain_comparability", {})
        return bool(values.get(domain, False)) if isinstance(values, dict) else False

    @staticmethod
    def _guided_session_is_trustworthy(session: CollectionRun) -> bool:
        if bool(session.summary.get("trustworthy_health_baseline", False)):
            return True
        metadata = session.metadata if isinstance(session.metadata, dict) else {}
        steps = metadata.get("steps", {})
        if not isinstance(steps, dict):
            return False
        health = steps.get("health", {})
        collectors = {"scan", "startup", "process", "behavior", "posture"}
        return bool(
            session.status in {"Completed", "Partial"}
            and collectors.issubset(steps)
            and isinstance(health, dict)
            and health.get("comparable")
            and health.get("fresh")
            and not health.get("failed")
            and str(metadata.get("health_assessment_id", ""))
        )

    def allow_selected_finding(self) -> None:
        if not self._policy_allows("allowlist"):
            return
        finding = self.current_selected_finding
        if finding is None:
            selected = self.findings_tree.selection() if hasattr(self, "findings_tree") else []
            if selected:
                finding = self.finding_by_id.get(selected[0])
        if finding is None:
            messagebox.showinfo("IronShield", "Select a file finding first.")
            return
        if finding.sha256:
            self.workspace.add_allowlist_entry("hash", finding.sha256, f"Allowed from {finding.display_path}")
        else:
            self.workspace.add_allowlist_entry("path", finding.path, "Allowed by path because no hash was available.")
        if self.current_summary:
            self.workspace.ingest_scan(
                self.current_summary,
                scan_scope=self.current_summary_scope,
            )
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        self.refresh_health_assessment("triage:allowlist")
        messagebox.showinfo("IronShield", "Finding added to the allowlist. Original risk evidence is preserved in reports and triage.")

    def add_allowlist_hash(self) -> None:
        if not self._policy_allows("allowlist"):
            return
        value = simpledialog.askstring("IronShield", "Hash to allow:")
        if value:
            self.workspace.add_allowlist_entry("hash", value.strip(), "Manual hash allowlist entry.")
            self._refresh_workspace_views()

    def add_allowlist_path(self) -> None:
        if not self._policy_allows("allowlist"):
            return
        value = filedialog.askopenfilename(title="Choose file path to allow")
        if value:
            self.workspace.add_allowlist_entry("path", value, "Manual path allowlist entry.")
            self._refresh_workspace_views()

    def create_case(self) -> None:
        title = simpledialog.askstring("IronShield", "Case title:")
        case = self.workspace.create_case(title or None)
        self._refresh_workspace_views()
        self._select_tree_item(self.case_tree, case.id)
        self.show_view("cases")

    def add_selected_triage_to_case(self) -> None:
        selected_case = self.case_tree.selection() if hasattr(self, "case_tree") else []
        if not selected_case:
            messagebox.showinfo("IronShield", "Select a case first.")
            return
        selected_triage = self.triage_tree.selection() if hasattr(self, "triage_tree") else []
        if not selected_triage:
            messagebox.showinfo("IronShield", "Select triage item(s) first.")
            return
        self.workspace.add_triage_to_case(selected_case[0], list(selected_triage))
        self._refresh_workspace_views()
        self._select_tree_item(self.case_tree, selected_case[0])

    def save_selected_case_notes(self) -> None:
        selected = self.case_tree.selection() if hasattr(self, "case_tree") else []
        if not selected:
            return
        self.workspace.update_case_notes(selected[0], self.case_notes_text.get("1.0", "end").strip())
        self._refresh_workspace_views()
        self._select_tree_item(self.case_tree, selected[0])

    def export_selected_case_bundle(self) -> None:
        selected = self.case_tree.selection() if hasattr(self, "case_tree") else []
        if not selected:
            messagebox.showinfo("IronShield", "Select a case first.")
            return
        try:
            folder = self.workspace.export_case_bundle(
                selected[0],
                scan=self.current_summary,
                startup_items=self.current_startup,
                processes=self.current_processes,
                behavior=self.current_behavior,
                redact_sensitive=self.policy.redact_sensitive_exports,
            )
        except Exception as exc:
            messagebox.showerror("IronShield", f"Could not export case bundle: {exc}")
            return
        self._set_report_message(f"Case bundle exported:\n{folder}")
        self.show_view("reports")

    def set_selected_triage_status(self, status: str) -> None:
        selected = self.triage_tree.selection() if hasattr(self, "triage_tree") else []
        for record_id in selected:
            self.workspace.update_triage_status(record_id, status)
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        if selected:
            self.status_var.set(f"Updated {len(selected)} review item(s) to {status}")
            self.refresh_health_assessment(f"triage:{status}")

    def save_current_baseline(self) -> None:
        name = simpledialog.askstring("IronShield", "Baseline name:") or f"Baseline {self._safe_stamp()}"
        baseline = self.workspace.create_baseline(name, self.current_startup, self.current_processes, self.current_behavior)
        self._refresh_workspace_views()
        self._select_tree_item(self.baseline_tree, baseline.id)

    def compare_selected_baseline(self) -> None:
        selected = self.baseline_tree.selection() if hasattr(self, "baseline_tree") else []
        if not selected:
            messagebox.showinfo("IronShield", "Select a baseline first.")
            return
        self.current_baseline_diff = self.workspace.compare_to_baseline(
            selected[0],
            self.current_startup,
            self.current_processes,
            self.current_behavior,
        )
        self._populate_baseline_diff()

    def create_usn_checkpoint(self) -> None:
        volume = self._ask_usn_volume("Checkpoint NTFS volume")
        if not volume:
            return
        if self.usn_operation_in_progress:
            messagebox.showinfo("IronShield", "A USN journal operation is already running.")
            return
        existing = self.workspace.usn_checkpoint_for_volume(volume)
        if existing is not None and not messagebox.askyesno(
            "IronShield",
            f"Replace the saved {volume} checkpoint?\n\n"
            "The new checkpoint starts at the current journal cursor. Any changes not yet read from the existing checkpoint will no longer be collected by IronShield.",
        ):
            return
        self._set_usn_operation_state(True, f"Querying the existing {volume} USN Change Journal...")

        def worker() -> None:
            result = self.usn_provider.query_checkpoint(volume)
            self.ui_queue.put(("usn_checkpoint_result", result))

        threading.Thread(target=worker, daemon=True).start()

    def read_usn_changes(self) -> None:
        volume = self._selected_usn_volume() or self._ask_usn_volume("Read NTFS file changes")
        if not volume:
            return
        checkpoint = self.workspace.usn_checkpoint_for_volume(volume)
        if checkpoint is None:
            messagebox.showinfo("IronShield", f"Create a {volume} USN checkpoint before reading changes.")
            return
        if self.usn_operation_in_progress:
            messagebox.showinfo("IronShield", "A USN journal operation is already running.")
            return
        self._set_usn_operation_state(True, f"Reading a bounded file-change delta from {volume}...")

        def worker() -> None:
            result = self.usn_provider.read_since(
                checkpoint,
                max_records=1000,
                max_batches=8,
                buffer_size=64 * 1024,
                resolve_paths=True,
            )
            self.ui_queue.put(("usn_delta_result", result))

        threading.Thread(target=worker, daemon=True).start()

    def _ask_usn_volume(self, title: str) -> str | None:
        default_volume = self._selected_usn_volume() or Path.home().drive or "C:"
        value = simpledialog.askstring("IronShield", f"{title} (for example C:):", initialvalue=default_volume)
        if value is None:
            return None
        try:
            return normalize_volume(value)
        except ValueError as exc:
            messagebox.showerror("IronShield", str(exc))
            return None

    def _selected_usn_volume(self) -> str | None:
        if not hasattr(self, "usn_checkpoint_tree"):
            return None
        selected = self.usn_checkpoint_tree.selection()
        if not selected:
            return None
        values = self.usn_checkpoint_tree.item(selected[0], "values")
        if not values:
            return None
        try:
            return normalize_volume(str(values[0]))
        except ValueError:
            return None

    def _set_usn_operation_state(self, active: bool, message: str = "") -> None:
        self.usn_operation_in_progress = active
        state = "disabled" if active else "normal"
        if hasattr(self, "usn_checkpoint_button"):
            self.usn_checkpoint_button.configure(state=state)
        if hasattr(self, "usn_read_button"):
            self.usn_read_button.configure(state=state)
        if message:
            self.status_var.set(message)

    def _usn_checkpoint_complete(self, result: UsnOperationResult) -> None:
        self._set_usn_operation_state(False)
        if result.checkpoint is not None and result.status == "Checkpoint ready":
            self.workspace.set_usn_checkpoint(result.checkpoint)
            self.current_usn_delta = None
            self._refresh_workspace_views()
            if hasattr(self, "usn_checkpoint_tree") and self.usn_checkpoint_tree.exists(result.checkpoint.id):
                self._select_tree_item(self.usn_checkpoint_tree, result.checkpoint.id)
            self.status_var.set(result.detail)
            return
        self.status_var.set(result.detail)
        messagebox.showwarning("IronShield", "\n\n".join(part for part in (result.detail, result.guidance) if part))

    def _usn_delta_complete(self, result: UsnOperationResult) -> None:
        self._set_usn_operation_state(False)
        if result.delta is not None:
            self.current_usn_delta = result.delta
            self._refresh_workspace_views()
            self._refresh_home_metrics()
            if result.delta.checkpoint_after is not None and self.usn_checkpoint_tree.exists(result.delta.checkpoint_after.id):
                self._select_tree_item(self.usn_checkpoint_tree, result.delta.checkpoint_after.id)
        self.status_var.set(result.detail)
        if result.status in {"Reset required", "Permission limited", "Unsupported", "Failed"}:
            messagebox.showwarning("IronShield", "\n\n".join(part for part in (result.detail, result.guidance) if part))

    def _run_scan(
        self,
        paths: list[Path],
        recursive: bool,
        *,
        scan_scope: str = "folder",
    ) -> None:
        denied = [str(path) for path in paths if not self.policy.permits_scan_path(path)]
        if denied:
            messagebox.showerror("IronShield", "Managed policy does not permit scanning:\n\n" + "\n".join(denied))
            return
        if self.scan_in_progress:
            messagebox.showinfo("IronShield", "A scan is already running. Cancel it or wait for it to finish.")
            return
        self.scan_in_progress = True
        self.active_scan_scope = str(scan_scope).strip().casefold() or "unspecified"
        self.scan_cancel_event = threading.Event()
        self.scan_session_card.grid()
        self.cancel_scan_button.configure(state="normal")
        self.progress_var.set(0)
        self.progress_text_var.set("Starting scan")
        self.progress_detail_var.set(", ".join(str(path) for path in paths))
        self._set_busy(f"Scanning {', '.join(str(path) for path in paths)}")

        def worker() -> None:
            try:
                summary = self.scanner.scan_paths(
                    paths,
                    recursive=recursive,
                    cancel_event=self.scan_cancel_event,
                    progress_callback=self._queue_scan_progress,
                )
            except Exception as exc:  # UI boundary
                self.ui_queue.put(("scan_error", exc))
                return
            self.ui_queue.put(("scan_complete", summary))

        threading.Thread(target=worker, daemon=True).start()

    def cancel_scan(self) -> None:
        if self.scan_cancel_event is not None:
            self.scan_cancel_event.set()
            self.status_var.set("Cancelling scan")
            self.progress_text_var.set("Cancelling scan")
            self.progress_detail_var.set("A requested Defender scan may continue in Windows Security." if getattr(self, "joint_scan_in_progress", False) else "IronShield will stop after the current safe read completes.")

    def _queue_scan_progress(self, progress) -> None:
        with self.scan_progress_lock:
            self.scan_progress_latest = progress
            if not self.scan_progress_pending:
                self.scan_progress_pending = True
                self.ui_queue.put(("scan_progress", None))

    def audit_startup(self, select_view: bool = True) -> None:
        self._set_busy("Checking startup apps")

        def worker() -> None:
            try:
                items = self.startup_auditor.audit()
            except Exception as exc:  # UI boundary
                self.ui_queue.put(("startup_error", exc))
                return
            self.ui_queue.put(("startup_complete", (items, select_view)))

        threading.Thread(target=worker, daemon=True).start()

    def collect_processes(self, select_view: bool = True) -> None:
        self._set_busy("Collecting process snapshot")

        def worker() -> None:
            try:
                items = self.process_snapshot.collect()
            except Exception as exc:  # UI boundary
                self.ui_queue.put(("process_error", exc))
                return
            self.ui_queue.put(("process_complete", (items, select_view)))

        threading.Thread(target=worker, daemon=True).start()

    def collect_behavior(self, select_view: bool = True) -> None:
        self._set_busy("Collecting behavior and network snapshot")

        def worker() -> None:
            try:
                processes = self.process_snapshot.collect()
                summary = self.behavior_collector.collect(processes)
            except Exception as exc:  # UI boundary
                self.ui_queue.put(("behavior_error", exc))
                return
            self.ui_queue.put(("behavior_complete", (summary, processes, select_view)))

        threading.Thread(target=worker, daemon=True).start()

    def choose_watch_folder(self) -> None:
        path = filedialog.askdirectory(title="Choose folder to watch")
        if path:
            self.watch_path_var.set(path)

    def start_watcher(self) -> None:
        path = Path(self.watch_path_var.get())
        if not path.exists() or not path.is_dir():
            messagebox.showerror("IronShield", "Choose an existing folder first.")
            return
        try:
            self.watcher.start(path)
        except (OSError, ValueError, RuntimeError) as exc:
            messagebox.showerror("IronShield", str(exc))
            return
        self._clear_tree_if_empty(self.watch_tree)

    def stop_watcher(self) -> None:
        self.watcher.stop()

    def quarantine_selected(self) -> None:
        selected = self.findings_tree.selection()
        if not selected:
            return
        finding = self.finding_by_id.get(selected[0])
        if finding:
            self._quarantine_findings([finding])

    def quarantine_suspicious(self) -> None:
        findings = [
            finding
            for finding in self.current_findings
            if finding.is_suspicious and finding.source == "file" and "!/" not in finding.path and Path(finding.path).exists()
        ]
        if not findings:
            messagebox.showinfo("IronShield", "No current suspicious filesystem items are available to quarantine.")
            return
        self._quarantine_findings(findings)

    def _quarantine_findings(self, findings: list[ScanFinding]) -> None:
        if getattr(self, "joint_scan_in_progress", False):
            messagebox.showinfo("IronShield", "Wait for the combined check before taking a separate quarantine action.")
            return
        if not self._policy_allows("remediation"):
            return
        if not messagebox.askyesno("IronShield", f"Move {len(findings)} item(s) into the reversible quarantine vault?"):
            return
        quarantined = 0
        errors: list[str] = []
        for finding in findings:
            try:
                if not Path(finding.path).exists():
                    errors.append(f"{finding.display_path}: no longer present. Check Windows Security for any Defender action.")
                    continue
                self.vault.quarantine(finding)
                quarantined += 1
                record_id = None
                if finding.sha256:
                    record_id = self.workspace.upsert_triage(
                        kind="File",
                        stable_key=f"file:{finding.sha256}",
                        title=Path(finding.display_path).name or finding.display_path,
                        subject=finding.display_path,
                        risk_score=finding.risk_score,
                        risk_level=finding.risk_level,
                        reason_summary=finding.reason_summary,
                        sha256=finding.sha256,
                        source=finding.source,
                    ).id
                if record_id:
                    self.workspace.update_triage_status(record_id, "Quarantined")
            except Exception as exc:  # UI boundary
                errors.append(f"{finding.display_path}: {exc}")
        self._refresh_quarantine()
        self._refresh_workspace_views()
        if quarantined:
            self.refresh_health_assessment("triage:quarantined")
        message = f"Quarantined {quarantined} item(s)."
        if errors:
            message += "\n\n" + "\n".join(errors[:5])
        messagebox.showinfo("IronShield", message)

    def restore_selected(self) -> None:
        if not self._policy_allows("remediation"):
            return
        selected = self.quarantine_tree.selection()
        if not selected:
            return
        record = self.quarantine_by_id.get(selected[0])
        if not record:
            return
        try:
            preflight = self.vault.restore_preflight(record.id)
        except Exception as exc:
            messagebox.showerror("IronShield", str(exc))
            return
        if not preflight.source_exists or not preflight.hash_matches or not preflight.active:
            messagebox.showerror("IronShield", "Restore preflight failed:\n\n" + "\n".join(preflight.issues))
            return
        overwrite = False
        if preflight.destination_exists:
            if not messagebox.askyesno(
                "IronShield",
                "Original path already exists. Restore and overwrite it?\n\n"
                f"Destination: {preflight.destination_path}\n"
                f"SHA-256: {preflight.expected_sha256}",
            ):
                return
            overwrite = True
        else:
            issue_text = ("\n\n" + "\n".join(preflight.issues)) if preflight.issues else ""
            if not messagebox.askyesno(
                "IronShield",
                "Restore this quarantined file?\n\n"
                f"Destination: {preflight.destination_path}\n"
                f"SHA-256: {preflight.expected_sha256}"
                f"{issue_text}",
            ):
                return
        try:
            self.vault.restore(record.id, overwrite=overwrite)
        except Exception as exc:
            messagebox.showerror("IronShield", str(exc))
            return
        self._refresh_quarantine()

    def delete_selected_quarantine(self) -> None:
        if not self._policy_allows("remediation"):
            return
        selected = self.quarantine_tree.selection()
        if not selected:
            return
        record = self.quarantine_by_id.get(selected[0])
        if not record:
            return
        if not messagebox.askyesno("IronShield", "Permanently delete this quarantined file?"):
            return
        try:
            self.vault.delete_permanently(record.id)
        except Exception as exc:
            messagebox.showerror("IronShield", str(exc))
            return
        self._refresh_quarantine()

    def generate_default_reports(self) -> None:
        folder = reports_dir()
        stamp = self._safe_stamp()
        paths = [
            folder / f"IronShield_Report_{stamp}.html",
            folder / f"IronShield_Report_{stamp}.md",
            folder / f"IronShield_Report_{stamp}.json",
        ]
        posture_snapshot = self.posture_views.current_snapshot
        posture_changes = self.posture_views.current_changes
        diary = latest_change_diary(self.workspace)
        report_values = (
            self.current_summary,
            self.current_startup,
            self.current_processes,
            self.current_behavior,
            self.current_usn_delta,
            posture_snapshot,
            posture_changes,
            diary,
        )
        export_html(paths[0], *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        export_markdown(paths[1], *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        export_json(paths[2], *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        self._set_report_message("Generated:\n" + "\n".join(str(path) for path in paths))
        self.show_view("reports")

    def export_report(self, kind: str) -> None:
        suffix = {"html": ".html", "md": ".md", "json": ".json"}[kind]
        path = filedialog.asksaveasfilename(
            title=f"Export {kind.upper()} report",
            defaultextension=suffix,
            initialfile=f"IronShield_Report_{self._safe_stamp()}{suffix}",
        )
        if not path:
            return
        target = Path(path)
        report_values = (
            self.current_summary,
            self.current_startup,
            self.current_processes,
            self.current_behavior,
            self.current_usn_delta,
            self.posture_views.current_snapshot,
            self.posture_views.current_changes,
            latest_change_diary(self.workspace),
        )
        if kind == "html":
            export_html(target, *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        elif kind == "md":
            export_markdown(target, *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        else:
            export_json(target, *report_values, redact_sensitive=self.policy.redact_sensitive_exports)
        self._set_report_message(f"Generated {target}")

    def report_callback_exception(self, exc_type, value, traceback):
        log_operation("gui_action_failed", level="error", details={"error": str(value)})
        messagebox.showerror("IronShield", str(value))

    @staticmethod
    def _safe_stamp() -> str:
        from datetime import datetime

        return datetime.now().strftime("%Y%m%d_%H%M%S")

    def _drain_queue(self) -> None:
        deadline = time.perf_counter() + 0.008
        for _ in range(50):
            try:
                kind, payload = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._dispatch_ui_message(kind, payload)
            except Exception as exc:
                log_operation(
                    "gui_queue_handler_failed",
                    level="error",
                    details={"kind": kind, "error": str(exc)},
                )
                self.status_var.set(f"IronShield could not apply a {kind} update: {exc}")
            if time.perf_counter() >= deadline:
                break
        self.after(10 if not self.ui_queue.empty() else 150, self._drain_queue)

    def _dispatch_ui_message(self, kind: str, payload: object, *, committed=False) -> None:
        needs_commit = kind in {"scan_complete", "startup_complete", "process_complete", "behavior_complete", "watch_finding"}
        needs_commit = needs_commit or (kind == "usn_delta_result" and payload.delta is not None)
        if needs_commit and not committed:
            parent = self.guided_session_id if self.guided_run_active else None
            scope = self.active_scan_scope
            path = self.workspace.path
            self.status_var.set("Inspection finished; saving evidence in the background...")
            if kind == "scan_complete":
                self.cancel_scan_button.configure(state="disabled")
                self.progress_text_var.set("Saving scan results...")
            def commit():
                try:
                    update = prepare_collection(path, kind, payload, scan_scope=scope, parent_run_id=parent)
                    self.ui_queue.put(("collection_committed", (kind, payload, update)))
                except Exception as exc:
                    self.ui_queue.put(("collection_commit_error", (kind, payload, exc)))
            self.collection_executor.submit(commit)
            return
        if kind == "collection_committed":
            original_kind, original_payload, update = payload
            try:
                update.apply(self.workspace)
            except Exception as exc:
                self._dispatch_ui_message("collection_commit_error", (original_kind, original_payload, exc))
                return
            self._dispatch_ui_message(original_kind, original_payload, committed=True)
            return
        if kind == "collection_commit_error":
            original_kind, original_payload, error = payload
            if original_kind == "scan_complete":
                self.current_summary = original_payload
                self.current_findings = original_payload.findings
                self._populate_findings(self.findings_tree, self.current_findings)
                self.show_view("scan")
            if original_kind.endswith("_complete"):
                self._dispatch_ui_message(original_kind.replace("_complete", "_error"), error)
            else:
                if original_kind == "usn_delta_result":
                    self._set_usn_operation_state(False)
                self.status_var.set(f"Collected evidence could not be saved: {error}")
            log_operation("collection_commit_failed", level="error", details={"kind": original_kind, "error": str(error)})
            return
        if kind == "status":
                self.status_var.set(str(payload))
        elif kind == "endpoint_health":
                self._apply_endpoint_health(payload)  # type: ignore[arg-type]
        elif kind == "health_assessment":
                self._apply_health_reconciliation(payload)  # type: ignore[arg-type]
        elif kind == "health_assessment_error":
                self._health_reconciliation_error(payload)
        elif kind == "scan_complete":
                self._scan_complete(payload)  # type: ignore[arg-type]
        elif kind == "joint_progress":
                self.progress_text_var.set(str(payload))
        elif kind == "joint_complete":
                self._joint_complete(payload)
        elif kind == "joint_error":
                self.joint_scan_in_progress = False
                self._scan_error(payload)
        elif kind == "scan_progress":
                if payload is None:
                    with self.scan_progress_lock:
                        payload = self.scan_progress_latest
                        self.scan_progress_pending = False
                self._scan_progress(payload)  # type: ignore[arg-type]
        elif kind == "scan_error":
                self._scan_error(payload)  # type: ignore[arg-type]
        elif kind == "startup_complete":
                items, select_view = payload  # type: ignore[misc]
                self._startup_complete(items, select_view)  # type: ignore[arg-type]
        elif kind == "startup_error":
                self._startup_error(payload)  # type: ignore[arg-type]
        elif kind == "process_complete":
                items, select_view = payload  # type: ignore[misc]
                self._process_complete(items, select_view)  # type: ignore[arg-type]
        elif kind == "process_error":
                self._process_error(payload)  # type: ignore[arg-type]
        elif kind == "behavior_complete":
                summary, processes, select_view = payload  # type: ignore[misc]
                self._behavior_complete(summary, processes, select_view)  # type: ignore[arg-type]
        elif kind == "behavior_error":
                self._behavior_error(payload)  # type: ignore[arg-type]
        elif kind == "posture_progress":
                self.posture_views.collection_progress(payload)  # type: ignore[arg-type]
        elif kind == "posture_history":
                self.posture_views.apply_history(payload)
        elif kind == "posture_complete":
                self.posture_views.collection_complete(payload)  # type: ignore[arg-type]
                result, _select_view, _prepared = payload  # type: ignore[misc]
                self._guided_posture_complete(result)
        elif kind == "posture_error":
                self.posture_views.collection_error(payload)
                log_operation(
                    "posture_collection_failed",
                    level="error",
                    details={"error": str(payload)},
                )
                self._guided_posture_error(payload)
        elif kind == "posture_change_signal":
                self.posture_views.notification_received(payload)
        elif kind == "usn_checkpoint_result":
                self._usn_checkpoint_complete(payload)  # type: ignore[arg-type]
        elif kind == "usn_delta_result":
                self._usn_delta_complete(payload)  # type: ignore[arg-type]
        elif kind == "watch_finding":
                self._add_watch_finding(payload)  # type: ignore[arg-type]

    def _scan_complete(self, summary: ScanSummary) -> None:
        self.scan_in_progress = False
        if summary.coverage_complete and not summary.cancelled:
            self.scan_session_card.grid_remove()
        self.scan_cancel_event = None
        scan_scope = self.active_scan_scope
        self.active_scan_scope = "unspecified"
        self.current_summary_scope = scan_scope
        self.cancel_scan_button.configure(state="disabled")
        self.current_summary = summary
        self.current_findings = summary.findings
        if summary.total_count:
            self.progress_var.set(min(100, ((summary.scanned_count + summary.cached_count) / summary.total_count) * 100))
        else:
            self.progress_var.set(100)
        if summary.cancelled:
            self.status_var.set(f"Scan cancelled: {summary.scanned_count} scanned, {summary.cached_count} cached")
            self.progress_text_var.set("Scan cancelled")
            self.progress_detail_var.set(f"{summary.suspicious_count} item(s) had risk reasons before cancellation.")
            self.friend_summary.set(
                f"Scan cancelled after {summary.scanned_count} scanned file(s) and "
                f"{summary.cached_count} cached result(s). {summary.suspicious_count} item(s) had risk reasons."
            )
        else:
            self.status_var.set(f"Scan complete: {summary.scanned_count} scanned, {summary.cached_count} cached")
            self.progress_text_var.set("Scan complete" if summary.coverage_complete else "Scan finished with coverage limits")
            self.progress_detail_var.set(f"{summary.suspicious_count} item(s) had risk reasons.")
            self.friend_summary.set(
                f"Scanned {summary.scanned_count} file(s), reused {summary.cached_count} cached result(s), "
                f"found {summary.suspicious_count} item(s) with risk reasons."
            )
        self._populate_findings(self.findings_tree, summary.findings)
        self._populate_findings(self.friend_tree, summary.findings, limit=12)
        self._refresh_workspace_views()
        self._record_guided_step_outcome(
            "scan",
            status="Cancelled" if summary.cancelled else ("Done" if summary.coverage_complete else "Limited"),
            detail=f"{summary.scanned_count} scanned, {summary.suspicious_count} suspicious",
            comparable=summary.coverage_complete,
            fresh=summary.coverage_complete,
            failed=summary.cancelled,
            limitations=(
                (summary.cancel_reason or "The scan was cancelled; its absence findings are not comparable."),
            ) if summary.cancelled else (("Some files could not be fully inspected; this is not complete scan coverage.",) if any(f.inspection_status != "completed" for f in summary.findings) or not summary.findings else ()),
            child_kind="scan",
        )
        self._set_guide_step("triage", "Updated", f"{len(self.workspace.triage)} total triage item(s)")
        was_guided = self.guided_run_active
        self._refresh_home_metrics()
        if (
            not summary.cancelled
            and scan_scope in {"guided_check", "downloads", "folder", "usb"}
        ):
            self.refresh_health_assessment(
                f"eligible-scan:{scan_scope}",
            )
        if was_guided:
            self.show_view("guide")
        else:
            self.show_view("scan")

    def _scan_progress(self, progress: ScanProgress) -> None:
        if progress.total:
            self.progress_var.set(min(100, (progress.current / progress.total) * 100))
        elif progress.phase == "discovering":
            self.progress_var.set(0)
        self.progress_text_var.set(progress.message or progress.phase.title())
        if progress.path:
            self.progress_detail_var.set(progress.path)
            self.status_var.set(progress.message or f"{progress.phase.title()}: {progress.path}")

    def _scan_error(self, error: Exception) -> None:
        self.scan_in_progress = False
        self.scan_cancel_event = None
        self.active_scan_scope = "unspecified"
        self.cancel_scan_button.configure(state="disabled")
        self.progress_text_var.set("Scan failed")
        self.progress_detail_var.set(str(error))
        self.status_var.set("Scan failed")
        self._record_guided_step_outcome(
            "scan",
            status="Failed",
            detail=str(error),
            comparable=False,
            fresh=False,
            failed=True,
            limitations=("The Downloads scan failed; file-scan evidence from this session is incomplete.",),
        )
        messagebox.showerror("IronShield", f"Scan failed: {error}")

    def _startup_complete(self, items: list[AuditItem], select_view: bool = True) -> None:
        self.current_startup = items
        triage_records = any(item.risk_score >= 25 for item in items)
        self.status_var.set(f"Startup audit complete: {len(items)} item(s)")
        self.startup_tree.delete(*self.startup_tree.get_children())
        if not items:
            self._set_tree_empty(self.startup_tree, "No startup entries found", "No readable startup items were returned.")
        else:
            for item in items:
                self.startup_tree.insert(
                    "",
                    "end",
                    values=(item.risk_level, item.risk_score, item.name, item.location, item.reason_summary),
                    tags=(item.risk_level,),
                )
        self._refresh_home_metrics()
        self._refresh_workspace_views()
        if triage_records:
            self.refresh_health_assessment("evidence:startup")
        self._record_guided_step_outcome(
            "startup",
            status="Done" if collection_complete(collection_statuses(items, "startup")) else "Limited",
            detail=f"{len(items)} item(s); source coverage retained as limited",
            comparable=False,
            fresh=True,
            limitations=(
                "The current startup collector does not expose per-location access outcomes, so empty or missing entries are not used for automatic diary differences.",
            ),
            child_kind="startup",
        )
        if select_view:
            self.show_view("startup")

    def _startup_error(self, error: Exception) -> None:
        self.status_var.set("Startup audit failed")
        self._record_guided_step_outcome(
            "startup",
            status="Failed",
            detail=str(error),
            comparable=False,
            fresh=False,
            failed=True,
            limitations=("Startup evidence was not collected and cannot be compared.",),
        )
        messagebox.showerror("IronShield", f"Startup audit failed: {error}")

    def _process_complete(self, items: list[ProcessItem], select_view: bool = True) -> None:
        self.current_processes = items
        triage_records = any(item.risk_score >= 25 for item in items)
        self.status_var.set(f"Process snapshot complete: {len(items)} process(es)")
        self._populate_process_tree(items)
        self._refresh_home_metrics()
        self._refresh_workspace_views()
        if triage_records:
            self.refresh_health_assessment("evidence:process")
        path_limited = sum(1 for item in items if not item.executable_path)
        self._record_guided_step_outcome(
            "process",
            status="Done" if collection_complete(collection_statuses(items, "process")) else "Limited",
            detail=f"{len(items)} process(es); {path_limited} path-limited",
            comparable=False,
            fresh=True,
            limitations=(
                "A single process snapshot does not prove persistence; process diary entries remain deferred until repeated comparable sessions exist.",
            ),
            child_kind="process",
        )
        if select_view:
            self.show_view("processes")

    def _process_error(self, error: Exception) -> None:
        self.status_var.set("Process snapshot failed")
        self._record_guided_step_outcome(
            "process",
            status="Failed",
            detail=str(error),
            comparable=False,
            fresh=False,
            failed=True,
            limitations=("Process evidence was not collected and cannot be compared.",),
        )
        messagebox.showerror("IronShield", f"Process snapshot failed: {error}")

    def _populate_process_tree(self, items: list[ProcessItem]) -> None:
        self.process_tree.delete(*self.process_tree.get_children())
        if not items:
            self._set_tree_empty(self.process_tree, "No process data returned", "Process paths may be restricted on this system.")
        else:
            for item in items:
                self.process_tree.insert(
                    "",
                    "end",
                    values=(
                        item.risk_level,
                        item.risk_score,
                        item.pid,
                        item.name,
                        item.parent_name or "",
                        item.executable_path or "",
                        item.reason_summary,
                    ),
                    tags=(item.risk_level,),
                )

    def _behavior_complete(self, summary: BehaviorSummary, processes: list[ProcessItem], select_view: bool = True) -> None:
        self.current_behavior = summary
        self.current_processes = processes
        parent_run_id = self.guided_session_id if self.guided_run_active else None
        self._populate_process_tree(processes)
        self.status_var.set(
            f"Behavior snapshot complete: {len(summary.findings)} finding(s), "
            f"{len(summary.network_connections)} endpoint(s), "
            f"{len(summary.protection_events)} Defender control event(s)"
        )
        self.behavior_tree.delete(*self.behavior_tree.get_children())
        if not summary.findings:
            self._set_tree_empty(self.behavior_tree, "No behavior findings", "No high-signal process relationships were visible in the current snapshot.")
        else:
            for finding in summary.findings:
                self.behavior_tree.insert(
                    "",
                    "end",
                    values=(finding.risk_level, finding.risk_score, finding.category, finding.subject, finding.reason_summary),
                    tags=(finding.risk_level,),
                )
        self.network_tree.delete(*self.network_tree.get_children())
        if not summary.network_connections:
            self._set_tree_empty(self.network_tree, "No outbound endpoints", "No current outbound TCP endpoints were returned.")
        else:
            for connection in summary.network_connections:
                remote = f"{connection.remote_address}:{connection.remote_port or ''}"
                self.network_tree.insert(
                    "",
                    "end",
                    values=(connection.risk_level, connection.risk_score, connection.protocol, remote, connection.process_name or "", connection.reason_summary),
                    tags=(connection.risk_level,),
                )
        self.timeline_tree.delete(*self.timeline_tree.get_children())
        self.timeline_event_by_id.clear()
        if not summary.timeline_events:
            self._set_tree_empty(self.timeline_tree, "No event timeline entries", "Event logs were unavailable or no matching recent events were returned.")
        else:
            for index, event in enumerate(summary.timeline_events):
                fingerprint = str(event.metadata.get("event_fingerprint", "")).strip() if isinstance(event.metadata, dict) else ""
                item_id = fingerprint or f"timeline-event-{index}"
                if self.timeline_tree.exists(item_id):
                    item_id = f"{item_id}-{index}"
                self.timeline_tree.insert(
                    "",
                    "end",
                    iid=item_id,
                    values=(event.risk_level, event.risk_score, event.timestamp, event.category, event.subject, event.reason_summary),
                    tags=(event.risk_level,),
                )
                self.timeline_event_by_id[item_id] = event
        self.provider_tree.delete(*self.provider_tree.get_children())
        if not summary.provider_status:
            self._set_tree_empty(self.provider_tree, "No provider status", "No provider status was returned.")
        else:
            for provider, status in summary.provider_status.items():
                self.provider_tree.insert("", "end", values=(provider, status))
        self._refresh_home_metrics()
        self._refresh_workspace_views()
        self.refresh_health_assessment("evidence:behavior")
        self._record_guided_step_outcome(
            "behavior",
            status="Done" if collection_complete(provider_statuses_from_mapping(summary.provider_status)) else "Limited",
            detail=(
                f"{len(summary.findings)} finding(s), {len(summary.network_connections)} endpoint(s), "
                f"{len(summary.protection_events)} Defender event(s)"
            ),
            comparable=False,
            fresh=True,
            limitations=(
                "Behavior, network first-seen, and Defender event records remain contextual evidence and are not definitive Change Diary signals on their own.",
            ),
            child_kind="behavior",
        )
        self._set_guide_step("triage", "Updated", f"{len(self.workspace.triage)} total triage item(s)")
        if select_view:
            self.show_view("behavior")

    def _behavior_error(self, error: Exception) -> None:
        self.status_var.set("Behavior snapshot failed")
        self._record_guided_step_outcome(
            "behavior",
            status="Failed",
            detail=str(error),
            comparable=False,
            fresh=False,
            failed=True,
            limitations=("Behavior and network evidence was not collected and cannot be compared.",),
        )
        messagebox.showerror("IronShield", f"Behavior snapshot failed: {error}")

    def _add_watch_finding(self, finding: ScanFinding) -> None:
        self.status_var.set(f"Watcher scanned {finding.display_path}")
        self._clear_tree_if_empty(self.watch_tree)
        self._insert_finding(self.watch_tree, finding)
        self.current_findings.append(finding)
        self._refresh_home_metrics()
        self._refresh_workspace_views()
        if finding.is_suspicious:
            self.refresh_health_assessment("evidence:watcher")

    def _populate_findings(self, tree: ttk.Treeview, findings: list[ScanFinding], limit: int | None = None) -> None:
        jobs = getattr(self, "finding_render_jobs", {})
        self.finding_render_jobs = jobs
        if tree in jobs:
            self.after_cancel(jobs.pop(tree))
        tree.delete(*tree.get_children())
        if tree is self.findings_tree:
            self.finding_by_id.clear()
            self.current_selected_finding = None
            for button in self.finding_review_buttons:
                button.configure(state="disabled", cursor="arrow")
        display_findings = findings[:limit] if limit is not None else findings
        if not display_findings:
            self._set_tree_empty(tree, "No findings to show", "Clean or unscanned items will not need action.")
            return
        stack = [(iter(display_findings), "")]
        def render_batch():
            jobs.pop(tree, None)
            deadline = time.perf_counter() + .008
            count = 0
            while stack and count < 50 and time.perf_counter() < deadline:
                iterator, parent = stack[-1]
                try:
                    finding = next(iterator)
                except StopIteration:
                    stack.pop()
                    continue
                item = self._insert_finding(tree, finding, parent, include_children=False)
                if finding.children:
                    stack.append((iter(finding.children), item))
                count += 1
            if stack:
                jobs[tree] = self.after(1, render_batch)
        render_batch()

    def _insert_finding(self, tree: ttk.Treeview, finding: ScanFinding, parent: str = "", *, include_children=True):
        item_id = tree.insert(
            parent,
            "end",
            values=(finding.verdict, finding.risk_score, finding.display_path, finding.reason_summary, "Yes" if finding.cached else "No"),
            tags=(finding.risk_level,),
        )
        if tree is self.findings_tree:
            self.finding_by_id[item_id] = finding
        if include_children:
            for child in finding.children:
                self._insert_finding(tree, child, item_id)
        return item_id

    def _show_selected_finding(self) -> None:
        selected = self.findings_tree.selection()
        self._clear_reason_tooltips()
        self.reason_text.delete("1.0", "end")
        if not selected:
            return
        finding = self.finding_by_id.get(selected[0])
        if not finding:
            return
        self.current_selected_finding = finding
        for button in self.finding_review_buttons:
            button.configure(state="normal", cursor="hand2")
        self.detail_risk_var.set(f"{finding.verdict}  |  Score {finding.risk_score}")
        self.detail_risk_label.configure(bg=self._risk_bg(finding.risk_level), fg="#ffffff" if finding.risk_level in {"Critical", "High", "Medium"} else COLORS["text"])
        self.detail_title_var.set(Path(finding.display_path).name or finding.display_path)
        self.detail_meta_var.set(f"{finding.display_path}\nSize: {finding.size} bytes")
        self.detail_hash_var.set(finding.sha256 or "Not available")
        self.reason_text.insert("end", "Inspection result\n\n")
        self.reason_text.insert("end", f"{finding.verdict}\nStatic checks cannot guarantee that a file is safe.\n\n")
        if finding.inspection_limits:
            self.reason_text.insert("end", "Inspection limits\n" + "\n".join(finding.inspection_limits) + "\n\n")
        raw_score = finding.raw_score if finding.raw_score is not None else finding.risk_score
        if raw_score != finding.risk_score:
            self.reason_text.insert("end", f"Raw score: {raw_score}\n")
            self.reason_text.insert("end", f"Final score: {finding.risk_score}\n\n")
        if finding.score_adjustments:
            self.reason_text.insert("end", "Score adjustments\n")
            for adjustment in finding.score_adjustments:
                self.reason_text.insert("end", f"{adjustment.label} ({adjustment.delta:+d})\n")
                self.reason_text.insert("end", f"{adjustment.detail}\n")
            self.reason_text.insert("end", "\n")
        context_lines: list[str] = []
        if finding.signature_status:
            context_lines.append(f"Signature status: {finding.signature_status}")
        if finding.signer:
            context_lines.append(f"Signer: {finding.signer}")
        if finding.file_profile:
            if finding.file_profile.get("installer_like"):
                markers = ", ".join(finding.file_profile.get("installer_markers", [])) or "installer profile"
                context_lines.append(f"Installer profile: {markers}")
            if finding.file_profile.get("packed_or_compressed"):
                context_lines.append("Packed/compressed profile: yes")
        if finding.download_origin is not None:
            origin = finding.download_origin
            zone = f"{origin.zone_name} ({origin.zone_id})" if origin.zone_id is not None else origin.zone_name
            context_lines.append(f"Windows origin zone: {zone}")
            if origin.origin_host:
                context_lines.append(f"Origin source host: {origin.origin_host}")
            if origin.referrer_host:
                context_lines.append(f"Origin referrer host: {origin.referrer_host}")
            if origin.archive_ancestors:
                context_lines.append(f"Archive origin inherited from: {origin.archive_ancestors[-1]}")
            context_lines.append("Origin URLs are local metadata only; IronShield does not contact them.")
        if context_lines:
            self.reason_text.insert("end", "\n".join(context_lines) + "\n\n")
        if finding.reasons:
            for index, reason in enumerate(finding.reasons):
                self._insert_reason_detail(reason, index)
        else:
            self.reason_text.insert("end", "No risk reasons were found.")
        if finding.error:
            self.reason_text.insert("end", f"\n\nRead error: {finding.error}")

    def review_selected_finding(self) -> None:
        record = self._triage_record_for_selected_finding(create=True)
        if record is None:
            messagebox.showinfo("IronShield", "Select a finding first.")
            return
        if record.status == "New":
            self.workspace.update_triage_status(record.id, "Reviewing")
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        self.refresh_health_assessment("triage:reviewing")
        self.show_view("triage")
        self._select_tree_item(self.triage_tree, record.id)
        self.status_var.set("Finding opened in the Review workspace")

    def set_selected_finding_outcome(self, status: str) -> None:
        record = self._triage_record_for_selected_finding(create=True)
        if record is None:
            messagebox.showinfo("IronShield", "Select a finding first.")
            return
        self.workspace.update_triage_status(record.id, status)
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        self.refresh_health_assessment(f"triage:{status}")
        self.status_var.set(f"Finding marked {status}")

    def _triage_record_for_selected_finding(self, create: bool = False) -> TriageRecord | None:
        finding = self.current_selected_finding
        if finding is None:
            return None
        for record in self.workspace.triage.values():
            if finding.sha256 and record.sha256 == finding.sha256:
                return record
            if record.subject.casefold() in {finding.path.casefold(), finding.display_path.casefold()}:
                return record
        if not create:
            return None
        return self.workspace.upsert_triage(
            kind="File",
            stable_key=f"file:{finding.sha256 or finding.display_path}",
            title=Path(finding.display_path).name or finding.display_path,
            subject=finding.display_path,
            risk_score=finding.risk_score,
            risk_level=finding.risk_level,
            reason_summary=finding.reason_summary,
            sha256=finding.sha256,
            source=finding.source,
            status="New",
        )

    def _insert_reason_detail(self, reason, index: int) -> None:
        self.reason_text.insert("end", f"{reason.label} (+{reason.score})\n")
        self.reason_text.insert("end", f"{reason.detail}\n")
        tag = f"why_reason_{index}"
        self.reason_text.insert("end", "ⓘ Why this matters", (tag,))
        self.reason_text.insert("end", "\n\n")
        explanation = why_this_matters(reason)
        self.reason_text.tag_configure(tag, foreground=COLORS["accent"], underline=True)
        self.reason_text.tag_bind(tag, "<Enter>", lambda event, text=explanation: self._show_reason_tooltip(event, text))
        self.reason_text.tag_bind(tag, "<Leave>", lambda event: self._hide_reason_tooltip(event))
        self.reason_text.tag_bind(tag, "<Button-1>", lambda event, text=explanation: self._show_reason_tooltip(event, text))

    def _clear_reason_tooltips(self) -> None:
        if hasattr(self, "reason_tooltip"):
            self.reason_tooltip.hide()
        if not hasattr(self, "reason_text"):
            return
        for tag in self.reason_text.tag_names():
            if str(tag).startswith("why_reason_"):
                self.reason_text.tag_delete(tag)

    def _show_reason_tooltip(self, event, text: str) -> None:
        try:
            event.widget.configure(cursor="hand2")
        except tk.TclError:
            pass
        self.reason_tooltip.show(text, event.x_root, event.y_root)

    def _hide_reason_tooltip(self, event=None) -> None:
        if event is not None:
            try:
                event.widget.configure(cursor="")
            except tk.TclError:
                pass
        self.reason_tooltip.hide()

    def _show_selected_behavior_event(self) -> None:
        if not hasattr(self, "behavior_event_detail_text"):
            return
        self.behavior_event_detail_text.delete("1.0", "end")
        selected = self.timeline_tree.selection()
        if not selected:
            self.behavior_event_detail_text.insert("1.0", "Select an event to inspect its normalized evidence and available raw context.")
            return
        event = self.timeline_event_by_id.get(selected[0])
        if event is None:
            self.behavior_event_detail_text.insert("1.0", "No event detail is available for this row.")
            return
        show_raw = bool(self.behavior_event_raw_var.get())
        self.behavior_event_detail_text.insert("1.0", self._event_detail_text_from_event(event, show_raw))

    def _set_selected_behavior_event_review(self, status: str) -> None:
        selected = self.timeline_tree.selection()
        event = self.timeline_event_by_id.get(selected[0]) if selected else None
        if event is None or not self._is_reviewable_event(event):
            messagebox.showinfo("IronShield", "Select a PowerShell 4104 or Defender control timeline item first.")
            return
        fingerprint = self._event_fingerprint_from_event(event)
        if not fingerprint:
            messagebox.showinfo("IronShield", "This event does not include a stable review fingerprint.")
            return
        evidence_id = self._evidence_id_for_event_fingerprint(fingerprint)
        self.workspace.set_event_review_status(fingerprint, status, evidence_id=evidence_id)
        self.status_var.set(f"Event marked {status}")
        self._show_selected_behavior_event()
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        self.refresh_health_assessment(f"triage:event:{status}")

    def _set_current_investigation_event_review(self, status: str) -> None:
        evidence_id = self.current_investigation_evidence_id
        evidence = self.workspace.evidence.get(evidence_id or "")
        if evidence is None or not self._is_reviewable_event_evidence(evidence):
            messagebox.showinfo("IronShield", "Select PowerShell 4104 or Defender control evidence first.")
            return
        fingerprint = event_fingerprint_from_evidence(evidence)
        if not fingerprint:
            messagebox.showinfo("IronShield", "This evidence does not include a stable review fingerprint.")
            return
        self.workspace.set_event_review_status(fingerprint, status, evidence_id=evidence.id)
        self.status_var.set(f"Event marked {status}")
        self._show_evidence_detail(evidence)
        self._refresh_workspace_views()
        self._refresh_home_metrics()
        self.refresh_health_assessment(f"triage:event:{status}")

    def _refresh_current_investigation_detail(self) -> None:
        evidence = self.workspace.evidence.get(self.current_investigation_evidence_id or "")
        if evidence:
            self._show_evidence_detail(evidence)

    def _event_detail_text_from_event(self, event: TimelineEvent, show_raw: bool) -> str:
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        fingerprint = self._event_fingerprint_from_event(event)
        review = self.workspace.event_reviews.get(fingerprint) if fingerprint else None
        if review is None and fingerprint:
            review = self.workspace.event_review_for_evidence(self._evidence_id_for_event_fingerprint(fingerprint))
        return self._format_event_detail(
            timestamp=event.timestamp,
            provider=event.provider,
            event_id=event.event_id,
            risk_level=event.risk_level,
            risk_score=event.risk_score,
            subject=event.subject,
            detail=event.detail,
            metadata=metadata,
            reasons=event.reasons,
            review_status=review.status if review else "New",
            show_raw=show_raw,
        )

    def _event_detail_text_from_evidence(self, evidence, show_raw: bool) -> str:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        raw_reference = evidence.raw_reference if isinstance(evidence.raw_reference, dict) else {}
        provider = str(metadata.get("provider", raw_reference.get("provider", "")))
        event_id = self._safe_int(metadata.get("event_id", raw_reference.get("event_id")))
        review = self.workspace.event_review_for_evidence(evidence)
        return self._format_event_detail(
            timestamp=evidence.observed_at,
            provider=provider,
            event_id=event_id,
            risk_level=evidence.risk_level,
            risk_score=evidence.risk_score,
            subject=evidence.subject,
            detail=evidence.detail,
            metadata=metadata,
            reasons=raw_reference.get("reasons", []),
            review_status=review.status if review else "New",
            show_raw=show_raw,
        )

    def _format_event_detail(
        self,
        *,
        timestamp: str,
        provider: str,
        event_id: int | None,
        risk_level: str,
        risk_score: int,
        subject: str,
        detail: str,
        metadata: dict,
        reasons: object,
        review_status: str,
        show_raw: bool,
    ) -> str:
        if metadata.get("protection_control_event"):
            return self._format_defender_control_detail(
                timestamp=timestamp,
                provider=provider,
                event_id=event_id,
                risk_level=risk_level,
                risk_score=risk_score,
                subject=subject,
                detail=detail,
                metadata=metadata,
                reasons=reasons,
                review_status=review_status,
                show_raw=show_raw,
            )
        script_text = self._metadata_text(metadata, "script_block_text", "ScriptBlockText")
        rules = metadata.get("powershell_rules", [])
        matched_patterns = self._metadata_list(metadata.get("matched_patterns"))
        lines = [
            "PowerShell Event Detail" if self._metadata_event_id(metadata, event_id) == 4104 else "Event Detail",
            "",
            f"Timestamp: {self._sanitize_display(timestamp)}",
            f"Event ID: {event_id if event_id is not None else 'Not available'}",
            f"Provider/source: {self._sanitize_display(provider or 'Not available')}",
            f"User/account: {self._sanitize_display(self._metadata_text(metadata, 'user_account', 'User', 'UserSid', 'SubjectUserName') or 'Not available')}",
            f"Host/computer: {self._sanitize_display(self._metadata_text(metadata, 'host_name', 'computer_name', 'Computer', 'MachineName') or 'Not available')}",
            f"Process ID: {self._sanitize_display(self._metadata_text(metadata, 'process_id', 'ProcessId') or 'Not available')}",
            f"ScriptBlock ID: {self._sanitize_display(self._metadata_text(metadata, 'script_block_id', 'ScriptBlockId', 'ScriptBlock ID') or 'Not available')}",
            f"Review state: {review_status}",
            f"Risk: {risk_level} ({risk_score})",
            f"Activity: {self._sanitize_display(self._metadata_text(metadata, 'activity_state') or 'historical')}",
            "",
            "Why this was flagged",
        ]
        if rules:
            for rule in (rules if isinstance(rules, list) else []):
                if not isinstance(rule, dict):
                    continue
                lines.extend(
                    [
                        f"- Rule: {self._sanitize_display(rule.get('rule_id', 'unknown'))}",
                        f"  Matched: {self._sanitize_display(', '.join(self._metadata_list(rule.get('matched_patterns'))) or 'No explicit pattern recorded')}",
                        f"  Risk contribution: +{self._safe_int(rule.get('score')) or 0}",
                        f"  Explanation: {self._sanitize_display(rule.get('explanation', ''))}",
                    ]
                )
        elif reasons:
            for reason in (reasons if isinstance(reasons, list) else []):
                label = self._reason_value(reason, "label")
                code = self._reason_value(reason, "code")
                score = self._reason_value(reason, "score")
                detail_text = self._reason_value(reason, "detail")
                lines.extend(
                    [
                        f"- Rule: {self._sanitize_display(code or label or 'unknown')}",
                        f"  Risk contribution: +{score or 0}",
                        f"  Explanation: {self._sanitize_display(detail_text)}",
                    ]
                )
        else:
            lines.append("- No suspicious 4104 rule triggered.")
        if matched_patterns:
            lines.extend(["", "Matched keywords/patterns", self._sanitize_display(", ".join(matched_patterns))])
        lines.extend(["", "Script block text"])
        lines.append(self._sanitize_display(script_text or "Not available"))
        if not script_text and metadata.get("script_block_text_missing"):
            lines.append("Script block text was missing from this event record.")
        if show_raw:
            lines.extend(["", "Original event message", self._sanitize_display(self._metadata_text(metadata, "raw_message") or "Not available")])
            lines.extend(["", "Raw XML", self._sanitize_display(self._metadata_text(metadata, "raw_xml") or "Not available")])
        elif detail and not script_text:
            lines.extend(["", "Event summary", self._sanitize_display(detail)])
        if subject:
            lines.extend(["", f"Subject: {self._sanitize_display(subject)}"])
        return "\n".join(lines)

    def _format_defender_control_detail(
        self,
        *,
        timestamp: str,
        provider: str,
        event_id: int | None,
        risk_level: str,
        risk_score: int,
        subject: str,
        detail: str,
        metadata: dict,
        reasons: object,
        review_status: str,
        show_raw: bool,
    ) -> str:
        lines = [
            "Defender Control Event Detail",
            "",
            f"Timestamp: {self._sanitize_display(timestamp or 'Not available')}",
            f"Event ID: {event_id if event_id is not None else 'Not available'}",
            f"Provider/source: {self._sanitize_display(provider or 'Not available')}",
            f"Control: {self._sanitize_display(self._metadata_text(metadata, 'control') or 'Not available')}",
            f"Mode: {self._sanitize_display(self._metadata_text(metadata, 'mode') or 'Not available')}",
            f"Confidence: {self._sanitize_display(self._metadata_text(metadata, 'confidence') or 'Not available')}",
            f"Risk: {risk_level} ({risk_score})",
            f"Process: {self._sanitize_display(self._metadata_text(metadata, 'process_path') or 'Not available')}",
            f"Target/resource: {self._sanitize_display(self._metadata_text(metadata, 'target', 'resource') or 'Not available')}",
            f"Rule ID: {self._sanitize_display(self._metadata_text(metadata, 'rule_id') or 'Not available')}",
            f"Review state: {self._sanitize_display(review_status)}",
            "",
            "Summary",
            self._sanitize_display(subject or detail or "No summary was available."),
            "",
            "Why this matters",
        ]
        if reasons:
            for reason in (reasons if isinstance(reasons, list) else []):
                label = self._reason_value(reason, "label")
                detail_text = self._reason_value(reason, "detail")
                lines.append(f"- {self._sanitize_display(label or detail_text or 'Review this event with surrounding evidence.')}")
                if label and detail_text:
                    lines.append(f"  {self._sanitize_display(detail_text)}")
        else:
            lines.append("- Review this event with the correlated process, file, user, and policy context.")
        parse_warnings = self._metadata_list(metadata.get("parse_warnings"))
        if parse_warnings:
            lines.extend(["", "Parse warnings"])
            lines.extend(f"- {self._sanitize_display(warning)}" for warning in parse_warnings)
        lines.extend(
            [
                "",
                "Limitations",
                "Defender control events are evidence, not full attribution. They do not confirm malware by themselves.",
            ]
        )
        if show_raw:
            raw_reference = metadata.get("raw_event_reference", {})
            lines.extend(
                [
                    "",
                    "Original event message",
                    self._sanitize_display(detail or "Not available"),
                    "",
                    "Raw event reference",
                    self._sanitize_display(json.dumps(raw_reference, indent=2, sort_keys=True) if isinstance(raw_reference, dict) else str(raw_reference)),
                    "",
                    "Raw XML",
                    self._sanitize_display(self._metadata_text(metadata, "raw_xml") or "Not available"),
                ]
            )
        return "\n".join(lines)

    def _format_file_change_detail(self, evidence, show_raw: bool) -> str:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        warnings = self._metadata_list(metadata.get("parse_warnings"))
        reasons = self._metadata_list(metadata.get("reason_flags"))
        lines = [
            "NTFS File Change Detail",
            "",
            f"Observed: {self._sanitize_display(evidence.observed_at or 'Not available')}",
            f"Volume: {self._sanitize_display(self._metadata_text(metadata, 'volume') or 'Not available')}",
            f"Journal ID: {self._sanitize_display(self._metadata_text(metadata, 'journal_id') or 'Not available')}",
            f"USN: {self._sanitize_display(self._metadata_text(metadata, 'usn') or 'Not available')}",
            f"Change: {self._sanitize_display(self._metadata_text(metadata, 'change_type').replace('_', ' ') or 'Not available')}",
            f"Path/name: {self._sanitize_display(evidence.subject)}",
            f"File reference: {self._sanitize_display(self._metadata_text(metadata, 'file_reference_number') or 'Not available')}",
            f"Parent reference: {self._sanitize_display(self._metadata_text(metadata, 'parent_file_reference_number') or 'Not available')}",
            f"Confidence: {self._sanitize_display(self._metadata_text(metadata, 'confidence') or 'Not available')}",
            "",
            "Recorded reasons",
            self._sanitize_display(", ".join(reasons) or "No reason flags were available."),
        ]
        if warnings:
            lines.extend(["", "Parse/path warnings"])
            lines.extend(f"- {self._sanitize_display(warning)}" for warning in warnings)
        lines.extend(
            [
                "",
                "Limitations",
                "USN evidence shows that NTFS recorded a change. It does not identify the process or user that caused it and is not a malware verdict.",
            ]
        )
        if show_raw:
            lines.extend(
                [
                    "",
                    "Raw record",
                    self._sanitize_display(json.dumps(evidence.raw_reference, indent=2, sort_keys=True)),
                ]
            )
        return "\n".join(lines)

    def _format_download_origin_detail(self, evidence, show_raw: bool) -> str:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        warnings = self._metadata_list(metadata.get("parse_warnings"))
        ancestors = self._metadata_list(metadata.get("archive_ancestors"))
        raw = evidence.raw_reference if isinstance(evidence.raw_reference, dict) else {}
        link_values = raw.get("links", [])
        links = link_values if isinstance(link_values, list) else []
        zone_id = self._metadata_text(metadata, "zone_id")
        zone_name = self._metadata_text(metadata, "zone_name") or "Unknown"
        zone_display = f"{zone_name} ({zone_id})" if zone_id else zone_name
        lines = [
            "Download Origin Chain",
            "",
            f"Analyzed: {self._sanitize_display(evidence.observed_at or 'Not available')}",
            f"File / member: {self._sanitize_display(evidence.subject)}",
            f"Windows zone: {self._sanitize_display(zone_display)}",
            f"Source host: {self._sanitize_display(self._metadata_text(metadata, 'origin_host') or 'Not available')}",
            f"Referrer host: {self._sanitize_display(self._metadata_text(metadata, 'referrer_host') or 'Not available')}",
            f"Sanitized source URL: {self._sanitize_display(self._metadata_text(metadata, 'host_url') or 'Not available')}",
            f"Sanitized referrer URL: {self._sanitize_display(self._metadata_text(metadata, 'referrer_url') or 'Not available')}",
            f"Current path context: {self._sanitize_display(self._metadata_text(metadata, 'path_context') or 'Not identified')}",
            f"Confidence: {self._sanitize_display(self._metadata_text(metadata, 'confidence') or 'contextual')}",
            "",
            "Summary",
            self._sanitize_display(evidence.detail or evidence.reason_summary or "Origin metadata is available for review."),
        ]
        if ancestors:
            lines.extend(["", "Archive ancestry"])
            lines.extend(f"- {self._sanitize_display(value)}" for value in ancestors)
        if links:
            lines.extend(["", "Chain links"])
            for link in links:
                if not isinstance(link, dict):
                    continue
                kind = self._sanitize_display(str(link.get("kind", "context")))
                value = self._sanitize_display(str(link.get("value", "")))
                detail = self._sanitize_display(str(link.get("detail", "")))
                lines.append(f"- {kind}: {value}")
                if detail:
                    lines.append(f"  {detail}")
        if warnings:
            lines.extend(["", "Parse/privacy warnings"])
            lines.extend(f"- {self._sanitize_display(warning)}" for warning in warnings)
        lines.extend(
            [
                "",
                "Limitations",
                "Origin metadata and archive ancestry are provenance clues, not proof of downloader identity, extraction, execution, or malware. Recorded URLs are never contacted, and URL credentials, queries, and fragments are not retained.",
            ]
        )
        if show_raw:
            lines.extend(
                [
                    "",
                    "Normalized raw reference",
                    self._sanitize_display(json.dumps(raw, indent=2, sort_keys=True)),
                ]
            )
        return "\n".join(lines)

    def _populate_related_evidence(self, evidence) -> None:
        self.related_evidence_tree.delete(*self.related_evidence_tree.get_children())
        links = self.workspace.related_evidence(evidence.id)
        if not links:
            self._set_tree_empty(self.related_evidence_tree, "No related evidence", "No local correlation rules linked this evidence yet.")
            return
        for link in links:
            target_id = link.target_evidence_id if link.source_evidence_id == evidence.id else link.source_evidence_id
            target = self.workspace.evidence.get(target_id)
            target_title = f"{target.type}: {target.subject}" if target else target_id
            self.related_evidence_tree.insert(
                "",
                "end",
                values=(link.relationship, link.confidence, target_title, link.explanation),
            )

    def _is_powershell_4104_event(self, event: TimelineEvent) -> bool:
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        provider = event.provider.casefold()
        return event.event_id == 4104 and ("powershell" in provider or metadata.get("script_block_text"))

    def _is_defender_control_event(self, event: TimelineEvent) -> bool:
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        return bool(metadata.get("protection_control_event"))

    def _is_reviewable_event(self, event: TimelineEvent) -> bool:
        return self._is_powershell_4104_event(event) or self._is_defender_control_event(event)

    def _is_powershell_4104_evidence(self, evidence) -> bool:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        provider = str(metadata.get("provider", "")).casefold()
        return evidence.type == "Timeline" and self._metadata_event_id(metadata, None) == 4104 and ("powershell" in provider or metadata.get("script_block_text"))

    @staticmethod
    def _is_defender_control_evidence(evidence) -> bool:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        return evidence.type == "Timeline" and bool(metadata.get("protection_control_event"))

    def _is_reviewable_event_evidence(self, evidence) -> bool:
        return self._is_powershell_4104_evidence(evidence) or self._is_defender_control_evidence(evidence)

    def _event_fingerprint_from_event(self, event: TimelineEvent) -> str:
        metadata = event.metadata if isinstance(event.metadata, dict) else {}
        return str(metadata.get("event_fingerprint", "")).strip()

    def _evidence_id_for_event_fingerprint(self, fingerprint: str) -> str | None:
        for evidence_id, evidence in self.workspace.evidence.items():
            if event_fingerprint_from_evidence(evidence) == fingerprint:
                return evidence_id
        return None

    @staticmethod
    def _metadata_text(metadata: dict, *keys: str) -> str:
        for key in keys:
            value = metadata.get(key)
            if value is not None and value != "":
                return str(value)
        return ""

    @staticmethod
    def _metadata_list(value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item) for item in value if str(item)]
        if isinstance(value, tuple):
            return [str(item) for item in value if str(item)]
        text = str(value)
        return [text] if text else []

    @staticmethod
    def _metadata_event_id(metadata: dict, fallback: int | None) -> int | None:
        return IronShieldApp._safe_int(metadata.get("event_id", metadata.get("EventID", fallback)))

    @staticmethod
    def _reason_value(reason: object, key: str) -> object:
        if isinstance(reason, dict):
            return reason.get(key, "")
        return getattr(reason, key, "")

    @staticmethod
    def _safe_int(value: object) -> int | None:
        try:
            return int(value) if value is not None and value != "" else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _sanitize_display(value: object) -> str:
        text = str(value or "")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return "".join(ch if ch in {"\n", "\t"} or ord(ch) >= 32 else " " for ch in text)

    def _refresh_workspace_views(self) -> None:
        if hasattr(self, "investigation_timeline_tree"):
            self._refresh_investigations()
        if hasattr(self, "change_diary_tree"):
            self._populate_change_diary()
        if hasattr(self, "triage_tree"):
            self._populate_triage()
        if hasattr(self, "case_tree"):
            self._populate_cases()
        if hasattr(self, "baseline_tree"):
            self._populate_baselines()
        if hasattr(self, "usn_checkpoint_tree"):
            self._populate_usn_state()
        if hasattr(self, "allowlist_tree"):
            self._populate_allowlist()

    def _populate_change_diary(self) -> None:
        diary = latest_change_diary(self.workspace)
        self.change_diary_summary_var.set(change_diary_summary_text(diary))
        self.change_diary_tree.delete(*self.change_diary_tree.get_children())
        self.change_diary_by_item.clear()
        self.selected_change_diary_evidence = None
        self.change_diary_action_button.configure(text="Select a change", state="disabled")
        self.change_diary_detail_text.configure(state="normal")
        self.change_diary_detail_text.delete("1.0", "end")
        self.change_diary_detail_text.configure(state="disabled")
        if diary is None:
            self._set_tree_empty(
                self.change_diary_tree,
                "No completed comparison",
                "Run Full Check twice. IronShield will compare only validated, comparable evidence.",
            )
            return
        if not diary.baseline_available:
            self._set_tree_empty(
                self.change_diary_tree,
                "Trustworthy baseline established",
                "Run Full Check again to compare current health and posture evidence.",
            )
            return
        if not diary.items:
            self._set_tree_empty(
                self.change_diary_tree,
                "No notable comparable changes",
                "Evidence and comparison limitations remain visible in the summary above.",
            )
            return
        for item in diary.items:
            evidence = self.workspace.evidence.get(item.item_id)
            if evidence is None:
                continue
            item_id = self.change_diary_tree.insert(
                "",
                "end",
                values=(
                    item.category.value,
                    item.observed_at,
                    item.domain_id.replace("_", " ").title(),
                    item.title,
                    item.evidence_source,
                ),
                tags=(item.category.value,),
            )
            self.change_diary_by_item[item_id] = evidence

    def _show_selected_change_diary_item(self) -> None:
        selected = self.change_diary_tree.selection()
        evidence = self.change_diary_by_item.get(selected[0]) if selected else None
        self.selected_change_diary_evidence = evidence
        if evidence is None:
            self.change_diary_action_button.configure(text="Select a change", state="disabled")
            return
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        limitations = self._metadata_list(metadata.get("limitations"))
        evidence_refs = self._metadata_list(metadata.get("evidence_refs"))
        detail = "\n\n".join(
            part
            for part in (
                f"Category\n{metadata.get('category', 'Worth Reviewing')}",
                f"What changed\n{metadata.get('summary', evidence.subject)}",
                f"Why this matters\n{metadata.get('why_this_matters', evidence.reason_summary)}",
                f"Observed\n{metadata.get('observed_at', evidence.observed_at)}",
                f"Evidence source\n{metadata.get('evidence_source', 'IronShield workspace evidence')}",
                f"Evidence strength\n{metadata.get('evidence_strength', 'Derived')}",
                "Comparability / coverage limitations\n" + ("\n".join(f"- {item}" for item in limitations) if limitations else "No additional limitation was recorded."),
                f"Safe next step\n{metadata.get('recommended_action', 'Review the linked evidence.')}",
                f"Action boundary\n{metadata.get('action_boundary', 'IronShield will not change Windows settings or remediate automatically.')}",
                "Evidence references\n" + ("\n".join(evidence_refs) if evidence_refs else "No retained source reference."),
            )
            if part
        )
        self.change_diary_detail_text.configure(state="normal")
        self.change_diary_detail_text.delete("1.0", "end")
        self.change_diary_detail_text.insert("1.0", self._sanitize_display(detail))
        self.change_diary_detail_text.configure(state="disabled")
        action_id = str(metadata.get("action_id", ""))
        kind = str(metadata.get("kind", ""))
        self.change_diary_action_button.configure(
            text=(
                "Open relevant Windows page"
                if action_id
                else ("Open Protection changes" if kind == "Posture" else "Open Guided Check")
            ),
            state="normal",
        )

    def _open_selected_change_diary_action(self) -> None:
        evidence = self.selected_change_diary_evidence
        if evidence is None:
            return
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        action_id = str(metadata.get("action_id", ""))
        if action_id:
            self._open_health_action(action_id)
            return
        if str(metadata.get("kind", "")) == "Posture":
            self.show_view("posture_changes")
        else:
            self.show_view("guide")

    def _project_posture_result(self, result, prepared) -> None:
        if isinstance(prepared, Exception):
            raise prepared
        if prepared is None:
            raise ValueError("Posture workspace projection was not prepared")
        prepared.apply(self.workspace)
        projection = prepared.projection
        self._refresh_workspace_views()
        log_operation(
            "posture_snapshot_projected",
            details={
                "snapshot_id": result.snapshot.snapshot_id,
                "change_count": len(result.changes),
                "evidence_count": projection.evidence_count,
                "triage_count": projection.triage_count,
            },
        )
        self.refresh_health_assessment("posture-collection")

    def _guided_posture_complete(self, result: object) -> None:
        if not self.guided_run_active or "posture" not in self.guided_pending_steps:
            return
        snapshot = getattr(result, "snapshot", None)
        snapshot_id = str(getattr(snapshot, "snapshot_id", ""))
        cancelled = bool(getattr(result, "cancelled", False))
        warnings = tuple(str(item) for item in getattr(result, "collection_warnings", ()) if str(item))
        snapshot_validation = self.posture_storage.validate_snapshot_index()
        audit_validation = self.posture_storage.validate_audit_chain()
        integrity_valid = bool(snapshot_validation.valid and audit_validation.valid)
        comparable = bool(snapshot_id and not cancelled and integrity_valid)
        limitations = list(warnings)
        if cancelled:
            limitations.append("Posture collection was cancelled; the partial snapshot is not a current comparison baseline.")
        if not integrity_valid:
            limitations.append("Posture snapshot or audit integrity validation failed; posture changes were not compared.")
        if not bool(getattr(result, "complete", False)):
            limitations.append("The posture snapshot is partial; unavailable settings remain coverage gaps, not disabled protections.")
        machine = getattr(snapshot, "machine", None)
        references = {
            "posture_snapshot_id": snapshot_id,
            "machine_id_hash": str(getattr(machine, "machine_id_hash", "")),
            "coverage_percent": float(getattr(snapshot, "coverage_percent", 0.0)),
            "complete": bool(getattr(result, "complete", False)),
            "cancelled": cancelled,
        }
        session = self.workspace.runs.get(self.guided_session_id or "")
        if session is not None:
            session.metadata["posture_snapshot_id"] = snapshot_id
            session.metadata["machine_id_hash"] = references["machine_id_hash"]
            self.workspace.save()
        self._record_guided_step_outcome(
            "posture",
            status="Cancelled" if cancelled else ("Done" if comparable else "Limited"),
            detail=(
                f"Snapshot {snapshot_id[:12] or 'unavailable'}; "
                f"{references['coverage_percent']:.0f}% weighted coverage; {len(warnings)} warning(s)"
            ),
            comparable=comparable,
            fresh=True,
            failed=cancelled or not snapshot_id or not integrity_valid,
            limitations=tuple(limitations),
            child_kind="posture",
            references=references,
        )

    def _guided_posture_error(self, error: object) -> None:
        if not self.guided_run_active or "posture" not in self.guided_pending_steps:
            return
        self._record_guided_step_outcome(
            "posture",
            status="Failed",
            detail=str(error),
            comparable=False,
            fresh=False,
            failed=True,
            limitations=(
                "A fresh posture snapshot was not collected; prior posture evidence is not substituted as current state.",
            ),
        )

    def _refresh_investigations(self) -> None:
        self.investigation_timeline_tree.delete(*self.investigation_timeline_tree.get_children())
        self.investigation_entry_by_id.clear()
        entries = self.workspace.timeline_entries()
        if not entries:
            self._set_tree_empty(self.investigation_timeline_tree, "No investigation timeline yet", "Run a health check, scan, audit, or behavior check to create evidence.")
            self._clear_investigation_detail()
            return
        # The timeline projection is chronological; bound the newest evidence for
        # interactive review instead of permanently pinning the oldest 500 rows.
        for entry in reversed(entries[-500:]):
            item_id = self.investigation_timeline_tree.insert(
                "",
                "end",
                values=(entry.timestamp, entry.kind, entry.risk_level, entry.risk_score, entry.subject, entry.detail),
                tags=(entry.risk_level,),
            )
            self.investigation_entry_by_id[item_id] = entry

    def _run_investigation_search(self) -> None:
        query = self.investigation_search_var.get().strip()
        self.investigation_search_tree.delete(*self.investigation_search_tree.get_children())
        self.investigation_search_by_id.clear()
        if not query:
            self._set_tree_empty(self.investigation_search_tree, "No search yet", "Search by hash, path, process, endpoint, reason, note, case, or status.")
            return
        results = self.workspace.search(query)
        if not results:
            self._set_tree_empty(self.investigation_search_tree, "No matches", "Try a hash, path fragment, process name, endpoint, reason code, case title, or note.")
            return
        for result in results:
            item_id = self.investigation_search_tree.insert("", "end", values=(result.type, result.title, result.detail))
            self.investigation_search_by_id[item_id] = result
        self.status_var.set(f"Investigation search: {len(results)} result(s)")

    def _show_selected_search_result(self) -> None:
        selected = self.investigation_search_tree.selection()
        if not selected:
            return
        result = self.investigation_search_by_id.get(selected[0])
        if not result:
            return
        if getattr(result, "type", "") == "Evidence":
            evidence = self.workspace.evidence.get(result.id)
            if evidence:
                self._show_evidence_detail(evidence)
                return
        self.current_investigation_evidence_id = None
        self.investigation_detail_text.delete("1.0", "end")
        self.investigation_detail_text.insert(
            "1.0",
            f"{getattr(result, 'type', 'Result')}: {getattr(result, 'title', '')}\n\n{getattr(result, 'detail', '')}",
        )
        self.related_evidence_tree.delete(*self.related_evidence_tree.get_children())
        self._set_tree_empty(self.related_evidence_tree, "No related evidence", "Select an evidence result or timeline evidence item.")

    def _show_selected_investigation_entry(self) -> None:
        selected = self.investigation_timeline_tree.selection()
        if not selected:
            return
        entry = self.investigation_entry_by_id.get(selected[0])
        if not entry:
            return
        source_id = getattr(entry, "source_id", "")
        evidence = self.workspace.evidence.get(source_id)
        if evidence:
            self._show_evidence_detail(evidence)
            return
        self.current_investigation_evidence_id = None
        self.investigation_detail_text.delete("1.0", "end")
        self.investigation_detail_text.insert(
            "1.0",
            f"{getattr(entry, 'kind', 'Timeline')}: {getattr(entry, 'title', '')}\n"
            f"Time: {getattr(entry, 'timestamp', '')}\n"
            f"Subject: {getattr(entry, 'subject', '')}\n\n"
            f"{getattr(entry, 'detail', '')}",
        )
        self.related_evidence_tree.delete(*self.related_evidence_tree.get_children())
        self._set_tree_empty(self.related_evidence_tree, "No related evidence", "Related evidence appears for evidence timeline entries.")

    def _show_evidence_detail(self, evidence) -> None:
        self.current_investigation_evidence_id = evidence.id
        self.investigation_detail_text.delete("1.0", "end")
        if self._is_reviewable_event_evidence(evidence):
            self.investigation_detail_text.insert(
                "1.0",
                self._event_detail_text_from_evidence(evidence, bool(self.investigation_event_raw_var.get())),
            )
            self._populate_related_evidence(evidence)
            return
        if evidence.type == "DownloadOrigin":
            self.investigation_detail_text.insert(
                "1.0",
                self._format_download_origin_detail(evidence, bool(self.investigation_event_raw_var.get())),
            )
            self._populate_related_evidence(evidence)
            return
        if evidence.type == "FileChange":
            self.investigation_detail_text.insert(
                "1.0",
                self._format_file_change_detail(evidence, bool(self.investigation_event_raw_var.get())),
            )
            self._populate_related_evidence(evidence)
            return
        lines = [
            f"{evidence.type}: {evidence.title}",
            f"Risk: {evidence.risk_level} ({evidence.risk_score})",
            f"Observed: {evidence.observed_at}",
            f"Subject: {evidence.subject}",
            f"Reasons: {evidence.reason_summary or 'No risk reasons'}",
            "",
            "Metadata",
        ]
        for key, value in sorted(evidence.metadata.items()):
            if value is not None and value != "":
                lines.append(f"- {key}: {value}")
        self.investigation_detail_text.insert("1.0", "\n".join(lines))
        self._populate_related_evidence(evidence)

    def _clear_investigation_detail(self) -> None:
        self.current_investigation_evidence_id = None
        self.investigation_detail_text.delete("1.0", "end")
        self.investigation_detail_text.insert("1.0", "Select a timeline item or search result to inspect evidence, metadata, and related local context.")
        self.related_evidence_tree.delete(*self.related_evidence_tree.get_children())
        self._set_tree_empty(self.related_evidence_tree, "No related evidence", "Related evidence appears after selecting an evidence item.")

    def _populate_triage(self) -> None:
        self.triage_tree.delete(*self.triage_tree.get_children())
        self.triage_by_id.clear()
        records = self.workspace.sorted_triage()
        if not records:
            self._set_tree_empty(self.triage_tree, "No triage items", "Suspicious scan, startup, process, behavior, and network findings will appear here.")
            return
        for record in records:
            display_status = self.workspace.triage_display_status(record)
            self.triage_tree.insert(
                "",
                "end",
                iid=record.id,
                values=(display_status, record.risk_level, "—" if record.kind == "Defender" else record.risk_score, record.kind, record.title, record.subject, record.reason_summary),
                tags=(record.risk_level,),
            )
            self.triage_by_id[record.id] = record

    def _populate_cases(self) -> None:
        selected = self.case_tree.selection()
        self.case_tree.delete(*self.case_tree.get_children())
        self.case_by_id.clear()
        cases = self.workspace.sorted_cases()
        if not cases:
            self._set_tree_empty(self.case_tree, "No cases yet", "Create a case to group triage items, notes, and evidence bundles.")
            self._clear_case_detail()
            return
        for case in cases:
            self.case_tree.insert(
                "",
                "end",
                iid=case.id,
                values=(case.status, case.severity, case.title, len(case.triage_ids), case.updated_at),
            )
            self.case_by_id[case.id] = case
        if selected and selected[0] in self.case_by_id:
            self._select_tree_item(self.case_tree, selected[0])
            self._show_selected_case()

    def _show_selected_case(self) -> None:
        selected = self.case_tree.selection()
        if not selected:
            self._clear_case_detail()
            return
        case = self.case_by_id.get(selected[0])
        if not case:
            self._clear_case_detail()
            return
        self.case_item_tree.delete(*self.case_item_tree.get_children())
        for record_id in case.triage_ids:
            record = self.workspace.triage.get(record_id)
            if record:
                self.case_item_tree.insert("", "end", values=(record.status, record.risk_level, record.kind, record.subject), tags=(record.risk_level,))
        if not case.triage_ids:
            self._set_tree_empty(self.case_item_tree, "No attached triage", "Select triage rows, then use Add Triage.")
        self.case_notes_text.delete("1.0", "end")
        self.case_notes_text.insert("1.0", case.notes)

    def _clear_case_detail(self) -> None:
        if hasattr(self, "case_item_tree"):
            self.case_item_tree.delete(*self.case_item_tree.get_children())
            self._set_tree_empty(self.case_item_tree, "No case selected", "Select or create a case.")
        if hasattr(self, "case_notes_text"):
            self.case_notes_text.delete("1.0", "end")

    def _populate_baselines(self) -> None:
        selected = self.baseline_tree.selection()
        self.baseline_tree.delete(*self.baseline_tree.get_children())
        baselines = self.workspace.sorted_baselines()
        if not baselines:
            self._set_tree_empty(self.baseline_tree, "No baselines yet", "Save current startup, process, and network state as a baseline.")
            return
        for baseline in baselines:
            self.baseline_tree.insert(
                "",
                "end",
                iid=baseline.id,
                values=(
                    baseline.name,
                    baseline.created_at,
                    len(baseline.startup_subjects),
                    len(baseline.process_subjects),
                    len(baseline.network_subjects),
                ),
            )
        if selected:
            self._select_tree_item(self.baseline_tree, selected[0])

    def _populate_baseline_diff(self) -> None:
        self.baseline_diff_tree.delete(*self.baseline_diff_tree.get_children())
        diff = self.current_baseline_diff
        if diff is None:
            self._set_tree_empty(self.baseline_diff_tree, "No baseline comparison", "Save or select a baseline, then compare current state.")
            return
        rows = []
        for label, kind, items in (
            ("New", "Startup", diff.new_startup),
            ("Removed", "Startup", diff.removed_startup),
            ("New", "Process", diff.new_processes),
            ("Removed", "Process", diff.removed_processes),
            ("New", "Network", diff.new_network),
            ("Removed", "Network", diff.removed_network),
        ):
            rows.extend((label, kind, item) for item in items)
        if not rows:
            self._set_tree_empty(self.baseline_diff_tree, "No changes", f"Current state matches {diff.baseline_name}.")
            return
        for row in rows:
            self.baseline_diff_tree.insert("", "end", values=row)

    def _populate_usn_state(self) -> None:
        selected = self.usn_checkpoint_tree.selection()
        self.usn_checkpoint_tree.delete(*self.usn_checkpoint_tree.get_children())
        checkpoints = self.workspace.sorted_usn_checkpoints()
        if not checkpoints:
            self._set_tree_empty(self.usn_checkpoint_tree, "No USN checkpoint", "Create a checkpoint for an existing NTFS journal.")
        else:
            for checkpoint in checkpoints:
                self.usn_checkpoint_tree.insert(
                    "",
                    "end",
                    iid=checkpoint.id,
                    values=(checkpoint.volume, checkpoint.created_at, checkpoint.journal_id, checkpoint.next_usn, checkpoint.status),
                )
            if selected and self.usn_checkpoint_tree.exists(selected[0]):
                self._select_tree_item(self.usn_checkpoint_tree, selected[0])

        self.usn_change_tree.delete(*self.usn_change_tree.get_children())
        delta = self.current_usn_delta
        if delta is None:
            self._set_tree_empty(self.usn_change_tree, "No file-change delta", "Read from a saved checkpoint to create timeline evidence.")
            return
        if not delta.records:
            self._set_tree_empty(self.usn_change_tree, delta.status, delta.detail or "No matching file changes were returned.")
            return
        for record in delta.records:
            self.usn_change_tree.insert(
                "",
                "end",
                values=(
                    record.timestamp or "Unknown",
                    record.change_type.replace("_", " "),
                    record.path or record.file_name or record.file_reference_number,
                    record.confidence,
                ),
            )

    def _populate_allowlist(self) -> None:
        self.allowlist_tree.delete(*self.allowlist_tree.get_children())
        if not self.workspace.allowlist:
            self._set_tree_empty(self.allowlist_tree, "Allowlist is empty", "Allowed hashes and paths will appear here.")
            return
        for entry in self.workspace.allowlist:
            self.allowlist_tree.insert("", "end", values=(entry.kind, entry.value, entry.note, entry.created_at))

    @staticmethod
    def _select_tree_item(tree: ttk.Treeview, item_id: str) -> None:
        if tree.exists(item_id):
            tree.selection_set(item_id)
            tree.focus(item_id)
            tree.see(item_id)

    def _refresh_quarantine(self) -> None:
        if not hasattr(self, "quarantine_tree"):
            return
        self.quarantine_records = self.vault.list_records()
        self.quarantine_tree.delete(*self.quarantine_tree.get_children())
        self.quarantine_by_id.clear()
        if not self.quarantine_records:
            self._set_tree_empty(self.quarantine_tree, "Vault is empty", "Quarantined files will appear here with restore and delete options.")
        else:
            for record in self.quarantine_records:
                status = ("Active" if record.state == "active" else "Recovery needed") if record.active else "Restored" if record.restored_at else "Deleted"
                reasons = "; ".join(reason.label for reason in record.reasons)
                item_id = self.quarantine_tree.insert(
                    "",
                    "end",
                    values=(status, record.date_quarantined, record.original_path, record.sha256[:16], reasons),
                )
                self.quarantine_by_id[item_id] = record
        self._refresh_home_metrics()

    def _refresh_home_metrics(self) -> None:
        if not hasattr(self, "metric_vars"):
            return
        if self.current_summary:
            scanned = self.current_summary.scanned_count + self.current_summary.cached_count
            suspicious = self.current_summary.suspicious_count
        else:
            scanned = 0
            suspicious = 0
        active_quarantine = sum(1 for record in self.quarantine_records if record.active)
        self.metric_vars["scanned"].set(str(scanned))
        self.metric_vars["suspicious"].set(str(suspicious))
        self.metric_vars["quarantine"].set(str(active_quarantine))
        self.metric_vars["startup"].set(str(len(self.current_startup)))
        self.metric_vars["processes"].set(str(len(self.current_processes)))
        behavior_count = self.current_behavior.suspicious_count if self.current_behavior else 0
        self.metric_vars["behavior"].set(str(behavior_count))
        self.metric_vars["triage"].set(str(self._open_triage_count()))
        if self.current_health_assessment is not None:
            health_state = dashboard_state(
                self.current_health_assessment,
                self.current_health_trend,
            )
            outcome_title = health_state.health_label
            outcome_detail = health_state.summary_text
        elif self.endpoint_health is not None and not bool(self.endpoint_health.get("healthy")) and self.current_summary is None:
            presentation = health_presentation(self.endpoint_health, self.policy)
            outcome_title, outcome_detail = presentation["title"], presentation["detail"]
        else:
            outcome_title, outcome_detail = home_outcome(self.current_summary, self._open_triage_count())
        self.home_outcome_title_var.set(outcome_title)
        self.home_outcome_detail_var.set(outcome_detail)

    def _set_tree_empty(self, tree: ttk.Treeview, title: str, detail: str) -> None:
        tree.delete(*tree.get_children())
        values = [title, "", detail]
        columns = tree["columns"]
        while len(values) < len(columns):
            values.append("")
        tree.insert("", "end", values=values[: len(columns)], tags=("Empty",))

    @staticmethod
    def _clear_tree_if_empty(tree: ttk.Treeview) -> None:
        children = tree.get_children()
        if len(children) == 1 and "Empty" in tree.item(children[0], "tags"):
            tree.delete(children[0])

    @staticmethod
    def _risk_bg(level: str) -> str:
        return {
            "Critical": "#512650",
            "High": "#652738",
            "Medium": "#594522",
            "Low": "#163442",
            "Clean": "#183b35",
        }.get(level, COLORS["panel_soft"])

    def _set_report_message(self, message: str) -> None:
        if hasattr(self, "report_text"):
            self.report_text.delete("1.0", "end")
            self.report_text.insert("1.0", message)

    def _set_busy(self, message: str) -> None:
        self.status_var.set(message)

    def _policy_allows(self, action: str) -> bool:
        allowed = self.policy.remediation_enabled if action == "remediation" else self.policy.allowlist_changes_enabled
        if allowed:
            return True
        label = "Remediation" if action == "remediation" else "Allowlist changes"
        log_operation(
            "policy_action_blocked",
            level="warning",
            details={"action": action, "policy_version": self.policy.policy_version},
        )
        messagebox.showwarning(
            "IronShield managed policy",
            f"{label} are disabled in {self.policy.mode} mode. Findings remain available for review and export.",
        )
        return False

    def _close(self) -> None:
        self.collection_executor.shutdown(wait=False, cancel_futures=False)
        for job in getattr(self, "finding_render_jobs", {}).values():
            self.after_cancel(job)
        if hasattr(self, "overview_animation_job"):
            self.after_cancel(self.overview_animation_job)
        companion_window = getattr(self, "windows_companion_window", None)
        if companion_window is not None and companion_window.winfo_exists():
            companion_window.cancel.set()
        if self.scan_cancel_event is not None:
            self.scan_cancel_event.set()
        self.posture_views.close()
        self.watcher.stop()
        log_operation("gui_stopped")
        self.destroy()


def main() -> None:
    app = IronShieldApp()
    app.mainloop()
