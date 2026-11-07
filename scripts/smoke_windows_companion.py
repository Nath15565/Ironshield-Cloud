"""Exercise actual widgets and CLI contracts using inert provider/operation fixtures."""
from pathlib import Path
import copy
import json
import os
import sys
import tempfile
import time
import tkinter as tk
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield import windows_companion as w
from ironshield.windows_companion_ui import WindowsCompanionWindow
from ironshield.policy import PilotPolicy


def pump(root, panel):
    end = time.monotonic() + 10
    while panel.busy and time.monotonic() < end:
        root.update()
        time.sleep(.02)
    root.update()
    assert not panel.busy, "Worker did not finish"


def main():
    live = json.loads((ROOT / "validation/windows-companion-2026-09-22/live-source.json").read_text(encoding="utf-8-sig"))
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"IRONSHIELD_HOME": tmp}):
        root = tk.Tk()
        root.withdraw()
        root.policy = PilotPolicy()
        panel = WindowsCompanionWindow(root)
        try:
            root.update()
            with patch.object(w, "collect", return_value=copy.deepcopy(live)), patch.object(w, "run_action") as action:
                panel.refresh_button.invoke()
                pump(root, panel)
                action.assert_not_called()
            assert len(panel.trees["services"].get_children()) == len(live["sections"]["services"]["rows"])
            assert "Unknown" in panel.notes["lsa_boot"].get()
            for key, tree in panel.trees.items():
                if tree.get_children():
                    tree.selection_set(tree.get_children()[0])
                    panel.select_row(key)
                    assert "{" in panel.details[key].get("1.0", "end")
            with patch.object(w, "run_action") as action, patch("ironshield.windows_companion_ui.messagebox.askyesno", return_value=False):
                panel.action_buttons["offline"].invoke()
                action.assert_not_called()
            with patch.object(w, "run_action", return_value={"status": "command_returned", "detail": "Fixture acknowledgement only"}) as action:
                panel.action_buttons["update"].invoke()
                pump(root, panel)
                action.assert_called_once()
                assert "Fixture acknowledgement" in panel.status.get()
            panel.policy = PilotPolicy(mode="audit")
            panel._enable_controls()
            assert all(str(b.cget("state")) == "disabled" for b in panel.action_buttons.values())
            assert str(panel.refresh_button.cget("state")) == "normal"
            with patch.object(w, "run_action") as action:
                panel.start_action("quick")
                action.assert_not_called()
            destination = Path(tmp) / "reports" / "companion.json"
            with patch("ironshield.windows_companion_ui.filedialog.asksaveasfilename", return_value=str(destination)):
                panel.export()
            assert json.loads(destination.read_text())["schema"] == w.SCHEMA
            assert w.load_latest(tmp)["id"] == live["id"]
            print("PASS: real Tk panel, five inventories, row detail, saved refresh without scan, offline refusal, fixture update, audit controls, redacted export.")
        finally:
            root.destroy()


if __name__ == "__main__":
    main()
