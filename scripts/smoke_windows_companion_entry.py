"""Check the real application's companion entry points and window lifecycle."""
from pathlib import Path
import os
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def widgets(root):
    yield root
    for child in root.winfo_children():
        yield from widgets(child)


with tempfile.TemporaryDirectory() as temporary:
    os.environ["IRONSHIELD_HOME"] = temporary
    from ironshield.app import IronShieldApp
    app = IronShieldApp()
    app.withdraw()
    try:
        entries = [w for w in widgets(app) if "text" in w.keys() and str(w.cget("text")) == "Windows Companion"]
        assert len(entries) >= 2
        entries[0].invoke()
        app.update()
        original = app.windows_companion_window
        assert len(original.tabs.tabs()) == 5
        entries[1].invoke()
        assert app.windows_companion_window is original
        original.close()
        app.update()
        assert not original.winfo_exists()
        entries[1].invoke()
        app.update()
        assert app.windows_companion_window is not original
        print("PASS: Dashboard and Scan entry points open the same five-tab companion; close/reopen lifecycle works in the real app.")
    finally:
        app._close()
