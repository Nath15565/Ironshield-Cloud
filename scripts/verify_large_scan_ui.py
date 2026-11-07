"""Run a harmless 500-file scan and completion against copied history in real Tk."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.app import IronShieldApp
from ironshield.scanner import ScanProgress

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'validation/scan-performance-2026-09-22'
OUT.mkdir(parents=True, exist_ok=True)
source = Path(os.environ['LOCALAPPDATA']) / 'IronShield' / 'workspace.json'
with tempfile.TemporaryDirectory(prefix='ironshield-large-ui-') as tmp:
    root = Path(tmp)
    shutil.copy2(source, root / 'workspace.json')
    samples = root / 'samples'
    samples.mkdir()
    for i in range(500):
        (samples / f'ordinary-{i}.txt').write_text(f'Ordinary isolated benchmark document {i}.')
    with patch.dict(os.environ, IRONSHIELD_HOME=tmp), \
         patch.object(IronShieldApp, 'refresh_endpoint_health'), \
         patch.object(IronShieldApp, 'refresh_health_assessment'), \
         patch.object(IronShieldApp, '_show_first_run_onboarding'), \
         patch('ironshield.posture_ui.PostureViews.schedule_initial'):
        app = IronShieldApp()
        errors, gaps, navigation = [], [], []
        app.report_callback_exception = lambda *args: errors.append(str(args))
        previous = time.perf_counter()
        started = previous
        baseline_count = len(app.workspace.evidence)
        jobs = []
        inspection_finished = None
        dispatch = app._dispatch_ui_message
        def tracking(kind, payload, **kwargs):
            global inspection_finished
            if kind == 'scan_complete' and not kwargs.get('committed'):
                inspection_finished = time.perf_counter() - started
            dispatch(kind, payload, **kwargs)
        app._dispatch_ui_message = tracking
        def tick():
            global previous
            now = time.perf_counter()
            gaps.append(now - previous)
            previous = now
            jobs.append(app.after(25, tick))
        def navigate():
            before = time.perf_counter()
            app.show_view(('home', 'scan', 'posture_status')[len(navigation) % 3])
            navigation.append(time.perf_counter() - before)
            jobs.append(app.after(300, navigate))
        try:
            app.update()
            started = previous = time.perf_counter()
            tick()
            navigate()
            app._run_scan([samples], True, scan_scope='folder')
            deadline = time.perf_counter() + 150
            while app.scan_in_progress or getattr(app, 'finding_render_jobs', {}):
                assert time.perf_counter() < deadline, 'Large scan/UI completion timed out'
                app.update()
                time.sleep(.005)
            assert app.current_summary.scanned_count == 500
            assert len(app.finding_by_id) == 500
            assert len(app.workspace.evidence) >= baseline_count + 500
            assert not errors, errors
            # A slow worker must not be able to monopolize the Tk thread.
            assert len(navigation) > 5
            assert max(gaps) < 5, f'Unexpected UI stall: {max(gaps):.3f}s'
            result = {'files': 500, 'prior_evidence_count': baseline_count,
                      'inspection_seconds': round(inspection_finished, 3),
                      'end_to_end_seconds': round(time.perf_counter() - started, 3),
                      'navigation_count': len(navigation), 'max_navigation_seconds': round(max(navigation), 3),
                      'max_heartbeat_gap_seconds': round(max(gaps), 3), 'callback_errors': errors,
                      'all_results_displayed': True}
            queued = app.ui_queue.qsize()
            for i in range(10000):
                app._queue_scan_progress(ScanProgress('scanning', i, 10000, message=str(i)))
            assert app.ui_queue.qsize() <= queued + 1
            app._drain_queue()
            assert app.progress_text_var.get() == '9999'
            # A replaced render must not leak rows from the previous scan.
            app._populate_findings(app.findings_tree, app.current_findings)
            app._populate_findings(app.findings_tree, app.current_findings[:1])
            app.update()
            assert len(app.finding_by_id) == 1
            saved_count = len(app.workspace.evidence)
            with patch('ironshield.app.prepare_collection', side_effect=OSError('fixture persistence failure')), \
                 patch('ironshield.app.messagebox.showerror') as error_dialog:
                app._run_scan([samples / 'ordinary-0.txt'], False, scan_scope='file')
                deadline = time.perf_counter() + 10
                while app.scan_in_progress:
                    assert time.perf_counter() < deadline
                    app.update()
                    time.sleep(.005)
                error_dialog.assert_called_once()
                assert len(app.current_findings) == 1
                assert len(app.workspace.evidence) == saved_count
            result['progress_coalescing_render_replacement_and_save_failure'] = 'passed'
            (OUT / 'large-ui.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
            print(json.dumps(result), flush=True)
        finally:
            for job in jobs:
                app.after_cancel(job)
            app.collection_executor.shutdown(wait=True)
            app._close()
