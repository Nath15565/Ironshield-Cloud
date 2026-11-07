"""Verify refresh and Review controls using a live harmless report and an inert UI fixture."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tkinter as tk
from unittest.mock import patch
from copy import deepcopy
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
home = ROOT / 'build/defender-followup' / ('widget-home-' + uuid.uuid4().hex)
os.environ['IRONSHIELD_HOME'] = str(home)
from ironshield.app import IronShieldApp
from ironshield.joint_check import save_result, load_check
from ironshield.scanner import MalwareRiskScanner, ScannerConfig

result = json.loads((ROOT / 'validation/defender-followup/live-source.json').read_text())
save_result(result, home)

def widgets(widget):
    yield widget
    for child in widget.winfo_children():
        yield from widgets(child)

def button(window, label):
    return next(w for w in widgets(window) if 'text' in w.keys() and str(w.cget('text')) == label)

def dialog(app):
    return [w for w in app.winfo_children() if isinstance(w, tk.Toplevel) and 'Combined File Check' in w.title()][-1]

class ReadOnlyClient:
    calls = []
    def snapshot(self, path, deadline):
        self.calls.append('snapshot')
        return {'ok': True, 'state': result['defender']['state_after'], 'records': [],
                'path_coverage': result['defender']['path_coverage_after']}
    def scan(self, *args):
        raise AssertionError('Refresh must not request another scan')

app = IronShieldApp()
try:
    app._joint_complete(result)
    app.update()
    window = dialog(app)
    content = next(w for w in widgets(window) if isinstance(w, tk.Text)).get('1.0', 'end')
    assert 'Coverage not verified' in content and 'Real-time protection: On' in content
    with patch('ironshield.joint_check.DefenderClient', ReadOnlyClient):
        button(window, 'Refresh Defender Result').invoke()
        deadline = time.monotonic() + 10
        while app.scan_in_progress and time.monotonic() < deadline:
            app.update()
            time.sleep(.03)
    assert not app.scan_in_progress and not app.joint_scan_in_progress
    assert ReadOnlyClient.calls == ['snapshot']
    assert load_check(home, result['id'])['revision'] == 1
    assert str(app.cancel_scan_button.cget('state')) == 'disabled'
    failed = deepcopy(result)
    failed['id'] = uuid.uuid4().hex
    failed['save_error'] = 'Simulated conflicting report revision'
    before_runs = set(app.workspace.runs)
    app._joint_complete(failed)
    assert set(app.workspace.runs) == before_runs
    inert = ROOT / 'build/defender-followup/widget-inert.cmd'
    inert.write_text('mshta.exe https://example.invalid/inert')
    simulated = deepcopy(result)
    simulated['id'] = uuid.uuid4().hex
    simulated['path'] = str(inert)
    simulated['ironshield'] = MalwareRiskScanner(ScannerConfig(use_signature_check=False)).scan_file(inert, use_cache=False).to_dict()
    simulated['summary'] = 'IronShield indicators need review (UI fixture)'
    save_result(simulated, home)
    app._joint_complete(simulated)
    app.show_view('triage')
    app.update()
    row = next(record for record in app.workspace.triage.values() if record.subject == str(inert))
    assert 'IronShield indicators need review' in row.reason_summary
    app.triage_tree.selection_set(row.id)
    app.open_selected_joint_check()
    app.update()
    window = dialog(app)
    window.geometry('850x620+80+80')
    window.lift()
    window.update()
    output = str(ROOT / 'validation/defender-followup/combined-result.png').replace("'", "''")
    script = ('''Add-Type -AssemblyName System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public class JointWindow {
[StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left,Top,Right,Bottom; }
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);
}'
[JointWindow]::SetProcessDPIAware() | Out-Null
$checkRect = New-Object JointWindow+Rect
''' + f"[JointWindow]::GetWindowRect([JointWindow]::GetAncestor([IntPtr]{window.winfo_id()},2),[ref]$checkRect) | Out-Null; "
              "$checkBitmap = New-Object System.Drawing.Bitmap(($checkRect.Right-$checkRect.Left),($checkRect.Bottom-$checkRect.Top)); "
              f"$checkGraphics = [System.Drawing.Graphics]::FromImage($checkBitmap); "
              "$checkGraphics.CopyFromScreen($checkRect.Left,$checkRect.Top,0,0,$checkBitmap.Size); "
              f"$checkBitmap.Save('{output}',[System.Drawing.Imaging.ImageFormat]::Png); "
              "$checkGraphics.Dispose(); $checkBitmap.Dispose()")
    subprocess.run(['powershell', '-NoProfile', '-Command', script], check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    button(window, 'Review').invoke()
    app.update()
    app.show_last_joint_check()
    app.update()
    assert dialog(app)
    print('Refresh button read history once without requesting a scan; cancellation reset, saved revision, static Review row, report link, and failed-save projection guard verified. Screenshot uses an explicitly labeled inert UI fixture.')
finally:
    app.destroy()
