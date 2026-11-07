"""Measure Tk responsiveness using a private copy of local history (no file scan)."""
import cProfile
import json
import os
from pathlib import Path
import pstats
import shutil
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.app import IronShieldApp

source = Path(os.environ['LOCALAPPDATA']) / 'IronShield'
output = ROOT / 'validation/responsive-ui-2026-09-22'
output.mkdir(parents=True, exist_ok=True)
tag = sys.argv[1] if len(sys.argv) > 1 else 'before'
with tempfile.TemporaryDirectory(prefix='ironshield-ui-profile-') as tmp:
    for name in ('posture', 'health'):
        if (source / name).exists():
            shutil.copytree(source / name, Path(tmp) / name)
    if (source / 'workspace.json').exists():
        shutil.copy2(source / 'workspace.json', Path(tmp) / 'workspace.json')
    with patch.dict(os.environ, IRONSHIELD_HOME=tmp), patch.object(IronShieldApp, '_show_first_run_onboarding'):
        app = IronShieldApp()
        errors = []
        app.report_callback_exception = lambda *args: errors.append(str(args))
        intervals = []
        navigation = []
        completions = []
        dispatch = app._dispatch_ui_message
        def track_dispatch(kind, payload):
            dispatch(kind, payload)
            if kind == 'posture_complete':
                completions.append({'projection_error': str(payload[2]) if isinstance(payload[2], Exception) else None})
        app._dispatch_ui_message = track_dispatch
        previous = time.perf_counter()
        def heartbeat():
            global previous
            now = time.perf_counter()
            intervals.append(now - previous)
            previous = now
            app.after(25, heartbeat)
        views = iter(('scan', 'posture_status', 'home', 'health_details') * 50)
        def navigate():
            started = time.perf_counter()
            app.show_view(next(views, 'home'))
            navigation.append(time.perf_counter() - started)
            app.after(700, navigate)
        app.after(25, heartbeat)
        app.after(700, navigate)
        # Explicit refresh exercises completion without waiting for a registry change.
        app.after(20000, lambda: app.posture_views.collect_now(False))
        app.after(75000, app.quit)
        profile = cProfile.Profile()
        profiling = '--no-profile' not in sys.argv
        if profiling:
            profile.enable()
        app.mainloop()
        if profiling:
            profile.disable()
            with (output / f'{tag}-profile.txt').open('w', encoding='utf-8') as stream:
                pstats.Stats(profile, stream=stream).strip_dirs().sort_stats('cumulative').print_stats(65)
        result = {'heartbeat_count': len(intervals), 'max_gap_seconds': max(intervals, default=0),
                  'gaps_over_250ms': sum(x > .25 for x in intervals), 'navigation_count': len(navigation),
                  'max_navigation_seconds': max(navigation, default=0), 'errors': errors}
        result['posture_completions'] = completions
        (output / f'{tag}.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(json.dumps(result), flush=True)
        app._close()
