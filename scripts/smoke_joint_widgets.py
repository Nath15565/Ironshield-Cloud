"""Exercise the combined-check UI with a recorded harmless live result."""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ['IRONSHIELD_HOME'] = str(ROOT / 'build/defender-joint/widget-home')
from ironshield.app import IronShieldApp
from ironshield.joint_check import save_result

result = json.loads((ROOT / 'validation/defender-joint/live-source.json').read_text(encoding='utf-8'))
save_result(result, Path(os.environ['IRONSHIELD_HOME']))
app = IronShieldApp()
try:
    app.show_view('scan')
    app.update()
    def widgets(widget):
        yield widget
        for child in widget.winfo_children():
            yield from widgets(child)
    texts = [str(w.cget('text')) for w in widgets(app) if 'text' in w.keys()]
    assert 'Check File with Defender' in texts
    assert 'Last Combined Check' in texts
    app.scan_in_progress = True
    app.joint_scan_in_progress = True
    app._joint_complete(result)
    app.update()
    assert not app.scan_in_progress and not app.joint_scan_in_progress
    import tkinter as tk
    window = next(w for w in app.winfo_children() if isinstance(w, tk.Toplevel) and 'Combined File Check' in w.title())
    content = next(w for w in widgets(window) if isinstance(w, tk.Text)).get('1.0', 'end')
    assert 'IRONSHIELD' in content and 'MICROSOFT DEFENDER' in content
    assert 'Checked:' in content and 'Real-time protection:' in content
    assert 'not a guarantee' in content
    assert str(app.cancel_scan_button.cget('state')) == 'disabled'
    window.lift()
    window.update()
    try:
        from PIL import ImageGrab
        bbox = (window.winfo_rootx(), window.winfo_rooty(), window.winfo_rootx() + window.winfo_width(), window.winfo_rooty() + window.winfo_height())
        ImageGrab.grab(bbox=bbox).save(ROOT / 'validation/defender-joint/combined-result.png')
    except ImportError:
        import subprocess
        x, y, width, height = window.winfo_rootx(), window.winfo_rooty(), window.winfo_width(), window.winfo_height()
        output = str(ROOT / 'validation/defender-joint/combined-result.png').replace("'", "''")
        script = (f"Add-Type -AssemblyName System.Drawing; $checkBitmap = New-Object System.Drawing.Bitmap({width},{height}); "
                  f"$checkGraphics = [System.Drawing.Graphics]::FromImage($checkBitmap); "
                  f"$checkGraphics.CopyFromScreen({x},{y},0,0,$checkBitmap.Size); "
                  f"$checkBitmap.Save('{output}',[System.Drawing.Imaging.ImageFormat]::Png); "
                  "$checkGraphics.Dispose(); $checkBitmap.Dispose()")
        subprocess.run(['powershell', '-NoProfile', '-Command', script], check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    window.destroy()
    app.show_last_joint_check()
    app.update()
    assert any(isinstance(w, tk.Toplevel) and 'Combined File Check' in w.title() for w in app.winfo_children())
    print('Combined-check controls, completion, source labels, protection state, cancellation reset and saved-result reopening verified.')
finally:
    app.destroy()
