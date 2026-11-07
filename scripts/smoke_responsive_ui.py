"""Exercise actual Tk navigation while history and projection workers are blocked."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from ironshield.app import IronShieldApp
from ironshield.ui_state import VIEW_TO_GROUP
from test_posture_responsiveness import result


with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, IRONSHIELD_HOME=tmp), \
     patch.object(IronShieldApp, 'refresh_endpoint_health'), \
     patch.object(IronShieldApp, '_show_first_run_onboarding'), \
     patch('ironshield.posture_ui.PostureViews.schedule_initial'):
    app = IronShieldApp()
    errors = []
    app.report_callback_exception = lambda *args: errors.append(str(args))
    def pump_until(predicate, timeout=10):
        deadline = time.perf_counter() + timeout
        while not predicate():
            assert time.perf_counter() < deadline, 'Timed out waiting for UI completion'
            app.update()
            time.sleep(.005)
    release = threading.Event()
    entered = threading.Event()
    main_thread = threading.get_ident()
    try:
        pump_until(lambda: not app.posture_views.history_refreshing)
        original_prepare = app.posture_views.prepare_result
        def blocked_prepare(*args):
            assert threading.get_ident() != main_thread
            entered.set()
            assert release.wait(10)
            return original_prepare(*args)
        app.posture_views.prepare_result = blocked_prepare
        with patch.object(app.posture_service, 'collect', return_value=result()):
            assert app.posture_views.collect_now(False)
            pump_until(entered.is_set)
            started = time.perf_counter()
            clicks = 0
            while time.perf_counter() - started < 1:
                app.show_view(('scan', 'posture_status', 'home')[clicks % 3])
                app.update()
                clicks += 1
                time.sleep(.01)
            assert clicks >= 3, f'Only {clicks} rendered navigations during blocked projection'
            assert app.posture_views.collecting
            assert not app.workspace.triage
            release.set()
            pump_until(lambda: not app.posture_views.collecting)
            pump_until(lambda: not app.posture_views.history_refreshing)
            assert app.workspace.triage
        # A locked/slow history read must not lock up navigation either.
        release.clear()
        entered.clear()
        original_read = app.posture_views._read_history
        def blocked_history():
            assert threading.get_ident() != main_thread
            entered.set()
            assert release.wait(10)
            return original_read()
        with patch.object(app.posture_views, '_read_history', side_effect=blocked_history):
            app.posture_views.refresh()
            pump_until(entered.is_set)
            for view in ('home', 'scan', 'posture_status'):
                app.show_view(view)
                app.update()
                assert app.current_view == view
            app.posture_views.refresh()  # coalesced refresh must eventually show latest data
            release.set()
            pump_until(lambda: not app.posture_views.history_refreshing)
        # Failure preserves the authoritative observation and restores controls.
        with patch.object(app.posture_service, 'collect', return_value=result()), \
             patch.object(app.posture_views, 'prepare_result', side_effect=OSError('fixture storage unavailable')):
            assert app.posture_views.collect_now(False)
            pump_until(lambda: not app.posture_views.collecting)
            assert 'projection failed' in app.status_var.get()
        pump_until(lambda: not app.posture_views.history_refreshing)
        for view in VIEW_TO_GROUP:
            app.show_view(view)
            app.update()
            assert app.current_view == view
            assert app.views[view].winfo_ismapped()
        cached = {group: (frame, dict(buttons)) for group, (frame, buttons) in app.subnav_groups.items()}
        for group, (frame, buttons) in cached.items():
            for view, button in buttons.items():
                app.show_view(view)
                button.invoke()
                app.update()
                assert app.current_view == view
                assert app.subnav_groups[group][0] is frame
                assert app.subnav_buttons[view] is button
        assert not errors, errors
        print(f'PASS: {clicks} navigations while projection blocked; history, coalescing, publication, failure recovery, all views and reused tab actions passed.')
    finally:
        release.set()
        app._close()
