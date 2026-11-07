"""Packaged GUI startup and harmless scanner checks using isolated app data."""
from pathlib import Path
import ctypes
from ctypes import wintypes
import json
import os
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
preview = sys.argv[1] if len(sys.argv) > 1 else 'dark-ui'
BUNDLE = ROOT / 'dist' / preview / 'IronShield'
OUT = ROOT / 'validation' / (preview + '-2026-09-22')
OUT.mkdir(parents=True, exist_ok=True)
home = ROOT / 'build' / preview / ('package-home-' + uuid.uuid4().hex)
home.mkdir(parents=True)
env = dict(os.environ, IRONSHIELD_HOME=str(home))
sample = home / "harmless-ui-check.txt"
sample.write_text("IronShield dark interface verification. Harmless ordinary text.", encoding="utf-8")
results = {}
for name in ("IronShield.exe", "IronShieldCLI.exe"):
    completed = subprocess.run([str(BUNDLE / name), "scan", str(sample), "--json"],
                               capture_output=True, timeout=30, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
    assert completed.returncode == 0, (name, completed.stderr)
    payload = json.loads(completed.stdout.decode("utf-8-sig"))
    summary = payload["summary"]
    assert summary.get("scanned_count", 0) + summary.get("cached_count", 0) == 1, summary.keys()
    results[name] = {"harmless_scan": "passed"}

if preview == 'scan-performance':
    samples = home / 'ordinary-files'
    samples.mkdir()
    for i in range(20):
        (samples / f'document-{i}.txt').write_text(f'Ordinary packaged scanner test {i}.', encoding='utf-8')
    baseline = None
    for name, workers in (('IronShieldCLI.exe', 1), ('IronShield.exe', 4)):
        private_home = home / f'workers-{workers}'
        private_home.mkdir()
        completed = subprocess.run([str(BUNDLE / name), 'scan', str(samples), '--workers', str(workers), '--json'],
            capture_output=True, timeout=45, env=dict(env, IRONSHIELD_HOME=str(private_home)),
            creationflags=subprocess.CREATE_NO_WINDOW)
        assert completed.returncode == 0, completed.stderr
        report = json.loads(completed.stdout.decode('utf-8-sig'))['summary']
        assert report['scanned_count'] == 20 and not report['cancelled']
        findings = [(f['path'], f['sha256'], f['risk_score'], f['reasons'], f.get('error')) for f in report['findings']]
        if baseline is None:
            baseline = findings
        assert findings == baseline
    results['packaged_worker_parity'] = '20 files, fresh isolated caches, sequential CLI and four-worker GUI entry point agree.'

app = subprocess.Popen([str(BUNDLE / "IronShield.exe")], env=env)
user32 = ctypes.windll.user32
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
windows = []
@callback_type
def visit(hwnd, _):
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if pid.value == app.pid and user32.IsWindowVisible(hwnd):
        title = ctypes.create_unicode_buffer(512)
        user32.GetWindowTextW(hwnd, title, 512)
        windows.append((hwnd, title.value))
    return True
try:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and app.poll() is None:
        windows.clear()
        user32.EnumWindows(visit, 0)
        if any(title.startswith("IronShield -") for _, title in windows):
            break
        time.sleep(.1)
    assert app.poll() is None, "Packaged GUI exited during startup"
    assert any(title.startswith("IronShield -") for _, title in windows), windows
    assert not any("Unhandled" in title or "Error" in title for _, title in windows), windows
    results["gui_startup"] = "Visible IronShield window created; closed through its normal WM_CLOSE handler."
finally:
    for hwnd, _ in windows:
        user32.PostMessageW(hwnd, 0x0010, 0, 0)
    try:
        app.wait(timeout=20)
    except subprocess.TimeoutExpired:
        app.kill()
        raise AssertionError("GUI did not close cooperatively")
assert app.returncode == 0, app.returncode
(OUT / "package-smoke.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
print(json.dumps(results, indent=2))
