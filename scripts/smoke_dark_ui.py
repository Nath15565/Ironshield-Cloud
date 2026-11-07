"""Real Tk render/interaction checks using isolated data and a saved Windows observation."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from unittest.mock import patch
from dataclasses import replace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.app import IronShieldApp
from ironshield.health.engine import HealthEngine
from ironshield.posture.models import PostureSnapshot
from ironshield.ui_state import VIEW_TO_GROUP
from ironshield.theme import COLORS


def widgets(widget):
    yield widget
    for child in widget.winfo_children():
        yield from widgets(child)


def capture(app, filename):
    app.attributes("-topmost", True)
    app.lift()
    app.update()
    process = subprocess.Popen(["powershell", "-NoProfile", "-File", str(ROOT / "scripts/capture_app_window.ps1"),
                    "-WindowHandle", str(app.winfo_id()), "-OutputPath", str(ROOT / "validation/dark-ui-2026-09-22" / filename)],
                   creationflags=subprocess.CREATE_NO_WINDOW)
    deadline = time.monotonic() + 20
    while process.poll() is None and time.monotonic() < deadline:
        app.update()
        time.sleep(.02)
    if process.poll() is None:
        process.kill()
        raise TimeoutError("Window capture did not finish")
    assert process.returncode == 0
    app.attributes("-topmost", False)


with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"IRONSHIELD_HOME": tmp}), \
     patch.object(IronShieldApp, "refresh_endpoint_health"), patch.object(IronShieldApp, "_show_first_run_onboarding"), \
     patch("ironshield.posture_ui.PostureViews.schedule_initial"):
    app = IronShieldApp()
    errors = []
    app.report_callback_exception = lambda *args: errors.append(str(args))
    try:
        app.geometry("1440x960+30+30")
        app.status_var.set("UI validation • saved Windows evidence")
        app.update()
        assert all(value.get() == "Not verified" for value, _ in app.overview_signals.values())
        assert app.health_score_var.get() == "--"
        capture(app, "overview-empty.png")
        snapshot = PostureSnapshot.from_dict(json.loads((ROOT / "validation/windows-companion-2026-09-22/posture-source.json").read_text(encoding="utf-8-sig"))["snapshot"])
        assessment = HealthEngine().assess(posture_snapshot=snapshot, endpoint_readiness=None, workspace=app.workspace, source="ui-saved-observation", now=datetime.fromisoformat(snapshot.collected_at))
        app._apply_health_dashboard(assessment, ())
        app.update()
        assert app.health_score_var.get() == ("--" if assessment.overall_score is None else str(assessment.overall_score))
        capture(app, "overview.png")
        # Knownness wins over a stale enabled-looking state.
        stale = replace(assessment, domains=tuple(replace(d, signals=tuple(replace(s, known=False, state="Enabled") for s in d.signals)) for d in assessment.domains))
        app._apply_health_dashboard(stale, ())
        assert all(value.get() == "Not verified" for value, _ in app.overview_signals.values())
        app._apply_health_dashboard(assessment, ())
        for view in VIEW_TO_GROUP:
            print("Navigate", view, flush=True)
            app.show_view(view)
            app.update()
            assert app.current_view == view
        app.show_view("posture_status")
        capture(app, "protection.png")
        app.show_view("scan")
        capture(app, "scanner.png")
        app.show_view("home")
        app.scan_in_progress = True
        end = time.monotonic() + .8
        while time.monotonic() < end:
            app.update()
            time.sleep(.02)
        assert app.overview_scan_title.get() == "Check in progress…"
        app.scan_in_progress = False
        app.open_windows_companion()
        app.update()
        companion = app.windows_companion_window
        assert companion.details["services"].cget("background") == COLORS["panel"]
        companion.close()
        # Verify file selection routes through existing handlers without performing a scan.
        with patch("ironshield.app.filedialog.askopenfilename", return_value="") as picker:
            next(w for w in widgets(app.views["home"]) if "text" in w.keys() and str(w.cget("text")) == "Choose file").invoke()
            picker.assert_called_once()
        with patch.object(app.posture_views, "collect_now", return_value=True) as collect:
            app.refresh_windows_overview()
            collect.assert_called_once_with(False)
        # A real, harmless one-file static scan checks progress-to-result wiring.
        sample = Path(tmp) / "ui-harmless.txt"
        sample.write_text("IronShield interface validation. Ordinary harmless text.", encoding="utf-8")
        with patch.object(app, "refresh_health_assessment"):
            app._run_scan([sample], recursive=False, scan_scope="file")
            end = time.monotonic() + 15
            while app.scan_in_progress and time.monotonic() < end:
                app.update()
                time.sleep(.02)
            assert not app.scan_in_progress
            assert app.current_summary.scanned_count == 1
            assert app.current_findings
            app.show_view("scan")
            finding_id = next(iter(app.finding_by_id))
            app.findings_tree.selection_set(finding_id)
            app.update()
            capture(app, "scanner-result.png")
        app.show_view("home")
        app.status_var.set("UI validation • saved Windows evidence")
        app.geometry("1180x760+30+30")
        app.update()
        capture(app, "overview-small.png")
        assert app.overview_canvas.winfo_width() > 800
        assert app.views["home"].winfo_width() < app.winfo_width()
        assert not errors, errors
        print("PASS: all navigation views, unknown/stale states, health-score binding, active-check animation, native picker routing, companion dark text, 1440x960 and 1180x760 renders.")
    finally:
        app._close()
