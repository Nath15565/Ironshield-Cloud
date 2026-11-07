"""A Windows-backed inspection panel; workers communicate through a polled queue."""
import json
import os
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from . import windows_companion as companion
from .file_safety import validate_output
from .operations import log_operation
from .paths import app_data_dir
from .redaction import redact
from .safe_io import safe_write_text

TITLES = {"defender_activity": "Defender activity", "firewall_rules": "Firewall rules",
          "scheduled_tasks": "Scheduled tasks", "services": "Services", "lsa_boot": "LSA boot evidence"}


class WindowsCompanionWindow(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.policy = app.policy
        self.title("IronShield — Windows Companion")
        from .theme import dark_titlebar
        self.caption_job = self.after(100, lambda: dark_titlebar(self))
        self.geometry("1100x750")
        self.minsize(800, 520)
        self.busy = False
        self.report = None
        self.messages = queue.Queue()
        self.cancel = threading.Event()
        self.status = tk.StringVar(value="Refresh to read Windows evidence. No scan starts automatically.")
        ttk.Label(self, text="Windows Companion", font=("Segoe UI", 16, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        ttk.Label(self, textvariable=self.status, wraplength=1000).pack(anchor="w", padx=14, pady=4)
        tools = ttk.Frame(self)
        tools.pack(fill="x", padx=14, pady=6)
        self.refresh_button = ttk.Button(tools, text="Refresh Windows Evidence", command=self.refresh)
        self.refresh_button.pack(side="left")
        ttk.Button(tools, text="Export Snapshot", command=self.export).pack(side="left", padx=8)
        ttk.Button(tools, text="Open Windows Security", command=self.open_security).pack(side="left")
        self.stop_button = ttk.Button(tools, text="Stop Waiting", command=self.cancel.set, state="disabled")
        self.stop_button.pack(side="right")
        actions = ttk.Frame(self)
        actions.pack(fill="x", padx=14, pady=4)
        self.action_buttons = {}
        for key, label in (("quick", "Defender Quick Scan"), ("full", "Defender Full Scan"),
                           ("update", "Update Defender"), ("offline", "Defender Offline Scan…")):
            button = ttk.Button(actions, text=label, command=lambda a=key: self.start_action(a))
            button.pack(side="left", padx=(0, 8))
            self.action_buttons[key] = button
        policy_note = companion.action_block_reason("quick", self.policy, True)
        ttk.Label(self, text=policy_note or "Scans use Defender's existing settings and may quarantine or remove threats.",
                  wraplength=1000).pack(anchor="w", padx=14, pady=4)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=14, pady=8)
        self.trees, self.notes, self.details = {}, {}, {}
        for key, title in TITLES.items():
            page = ttk.Frame(self.tabs)
            self.tabs.add(page, text=title)
            note = tk.StringVar(value=companion.NOTES[key])
            self.notes[key] = note
            ttk.Label(page, textvariable=note, wraplength=1000).pack(anchor="w", pady=6)
            rows = ttk.Frame(page)
            rows.pack(fill="both", expand=True)
            tree = ttk.Treeview(rows, columns=("name", "state", "detail"), show="headings", height=10)
            for column, width in (("name", 330), ("state", 155), ("detail", 410)):
                tree.heading(column, text=column.title())
                tree.column(column, width=width)
            scroll = ttk.Scrollbar(rows, command=tree.yview)
            tree.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            tree.pack(side="left", fill="both", expand=True)
            tree.bind("<<TreeviewSelect>>", lambda event, k=key: self.select_row(k))
            self.trees[key] = tree
            detail_frame = ttk.Frame(page)
            detail_frame.pack(fill="both", expand=True, pady=6)
            detail = tk.Text(detail_frame, height=9, wrap="word", state="disabled")
            detail_scroll = ttk.Scrollbar(detail_frame, command=detail.yview)
            detail.configure(yscrollcommand=detail_scroll.set)
            detail_scroll.pack(side="right", fill="y")
            detail.pack(fill="both", expand=True)
            self.details[key] = detail
        self.change_text = tk.StringVar(value="Changes appear after two complete saved observations.")
        ttk.Label(self, textvariable=self.change_text, wraplength=1000).pack(anchor="w", padx=14, pady=(0, 10))
        self.protocol("WM_DELETE_WINDOW", self.close)
        self._enable_controls()
        try:
            saved = companion.load_latest(app_data_dir(), self.policy.detailed_evidence_retention_days)
            if saved:
                self.display(saved)
                self.status.set("Saved observation from " + saved["collected_at"] + ". Refresh for current evidence.")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.status.set("Saved evidence could not be loaded: " + str(exc))
        self.poll_job = self.after(100, self.poll)

    def _enable_controls(self):
        self.refresh_button.configure(state="disabled" if self.busy else "normal")
        self.stop_button.configure(state="normal" if self.busy else "disabled")
        for key, button in self.action_buttons.items():
            blocked = companion.action_block_reason(key, self.policy, True)
            button.configure(state="disabled" if self.busy or blocked else "normal")

    def _start(self, work):
        if self.busy:
            return
        self.busy = True
        self.cancel = threading.Event()
        self._enable_controls()
        def worker():
            try:
                self.messages.put(work())
            except Exception as exc:
                self.messages.put(("error", str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def refresh(self):
        if self.busy:
            return
        self.status.set("Reading Windows evidence… Each provider reports its own coverage.")
        def work():
            report = companion.collect(cancel=self.cancel)
            try:
                companion.save_snapshot(report, app_data_dir(), self.policy.detailed_evidence_retention_days)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                report["save_error"] = str(exc)
            return "report", report
        self._start(work)

    def start_action(self, action):
        if self.busy:
            return
        if getattr(self.app, "scan_in_progress", False):
            self.status.set("Wait for the current IronShield or combined file check before requesting another scan.")
            return
        reason = companion.action_block_reason(action, self.policy, True)
        if reason:
            self.status.set(reason)
            return
        if action == "offline" and not messagebox.askyesno("Restart for Defender Offline scan?",
                "Windows will restart this computer for an offline scan. Save your work first. "
                "If device encryption is enabled, have your recovery key available. Restart and scan now?", parent=self):
            return
        if action in {"quick", "full"} and not messagebox.askyesno("Run Microsoft Defender scan?",
                "Defender may quarantine or remove threats using its current Windows settings. "
                "This scan is not limited to IronShield's selected folder. Continue?", parent=self):
            return
        self.status.set("Waiting for Defender. You can stop waiting; Windows may continue the operation.")
        def work():
            log_operation("defender_operation_requested", details={"action": action})
            result = companion.run_action(action, self.policy, confirm_restart=action == "offline", cancel=self.cancel)
            log_operation("defender_operation_returned", details={"action": action, "status": result["status"]})
            return "action", result
        self._start(work)

    def poll(self):
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                self.busy = False
                self._enable_controls()
                if kind == "report":
                    self.display(payload)
                    limited = sum(s["status"] != "Collected" for s in payload["sections"].values())
                    self.status.set(("Evidence collected; " + str(limited) + " provider(s) limited. " +
                        ("NOT SAVED: " + payload["save_error"] if payload.get("save_error") else "Snapshot saved at " + payload["collected_at"])))
                elif kind == "action":
                    self.status.set(payload["status"] + ": " + payload["detail"])
                else:
                    self.status.set("Operation failed: " + str(payload))
        except queue.Empty:
            pass
        self.poll_job = self.after(100, self.poll)

    def display(self, report):
        self.report = report
        for key, section in report["sections"].items():
            tree = self.trees[key]
            tree.delete(*tree.get_children())
            extra = " Runtime: " + section["runtime"] if key == "lsa_boot" and "runtime" in section else ""
            self.notes[key].set(section["status"] + " — " + str(len(section["rows"])) + " records. " + section["detail"] + extra + "\n" + section["note"])
            for index, row in enumerate(section["rows"]):
                if key == "defender_activity":
                    fields = row.get("Fields", {})
                    detail = " / ".join(str(fields[k]) for k in ("Threat Name", "Action Name", "Scan Parameters", "Stop Reason", "Error Description") if fields.get(k))
                    values = (row.get("Time"), row.get("Summary"), detail or "Event " + str(row.get("Id")))
                elif key == "firewall_rules":
                    values = (row.get("DisplayName"), str(row.get("Enabled")) + " / " + str(row.get("Action")),
                              str(row.get("Direction")) + " / " + str(row.get("Profile")) + " / " + str(row.get("Program")))
                elif key == "scheduled_tasks":
                    values = (row.get("Name"), row.get("State"), str(row.get("Actions")))
                elif key == "services":
                    values = (row.get("DisplayName"), str(row.get("StartMode")) + " / " + str(row.get("State")), row.get("PathName"))
                else:
                    values = (row.get("Time"), "Level " + str(row.get("Level")), row.get("Provider"))
                tree.insert("", "end", iid=str(index), values=values)
            self._detail(key, "Select a row for its Windows-reported details.\n\n" +
                         json.dumps(report.get("changes", {}).get(key, {}), indent=2))
        parts = []
        for key, change in report.get("changes", {}).items():
            parts.append(TITLES[key] + ": " + (", ".join(str(len(change[k])) + " " + k for k in ("added", "removed", "modified"))
                         if change["status"] == "Compared" else "not compared"))
        self.change_text.set("; ".join(parts) or "Changes require two complete saved observations.")

    def _detail(self, key, text):
        widget = self.details[key]
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def select_row(self, key):
        selection = self.trees[key].selection()
        if selection and self.report:
            self._detail(key, json.dumps(self.report["sections"][key]["rows"][int(selection[0])], indent=2))

    def export(self):
        if not self.report:
            return
        target = filedialog.asksaveasfilename(parent=self, defaultextension=".json", filetypes=[("JSON", "*.json")])
        if target:
            try:
                validate_output(Path(target), [], protected_root=app_data_dir())
                report = redact(self.report) if self.policy.redact_sensitive_exports else self.report
                safe_write_text(Path(target), json.dumps(report, indent=2))
            except (OSError, ValueError) as exc:
                messagebox.showerror("Export failed", str(exc), parent=self)

    def open_security(self):
        try:
            os.startfile("windowsdefender:")
        except OSError as exc:
            self.status.set(str(exc))

    def close(self):
        if self.busy:
            self.cancel.set()
            self.status.set("Stopping the current wait. Windows may continue a requested operation. Close again after the wait stops.")
            return
        self.after_cancel(self.poll_job)
        self.after_cancel(self.caption_job)
        self.destroy()
