"""Exercise desktop policy wiring and exports against owned harmless fixtures."""
import json
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.policy import PilotPolicy
from ironshield.models import ProcessItem


def main():
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        os.environ["IRONSHIELD_HOME"] = str(work / "data")
        from ironshield.app import IronShieldApp
        policy = PilotPolicy(allowed_scan_roots=(str(work),), max_scan_seconds=31, max_archive_seconds=2)
        # Suppress scheduled collection/onboarding; these checks inspect real Tk/controller state.
        with patch("ironshield.app.load_policy", return_value=policy), patch.object(IronShieldApp, "after", return_value="smoke"):
            app = IronShieldApp()
        app.withdraw()
        try:
            assert app.scanner.policy is policy
            assert app.scanner.config.archive_limits.timeout_seconds == 2
            assert app.watcher.scanner is not app.scanner
            assert app.watcher.scanner.policy is policy
            target = work / "ordinary.txt"
            target.write_text("Harmless owned desktop fixture.", encoding="utf-8")
            app.current_summary = app.scanner.scan_paths([target])
            app.current_processes = [ProcessItem(1, "fixture", str(target), 0, "Clean", command_line='fixture --token "synthetic secret"')]
            for kind in ("json", "html", "md"):
                output = work / ("export." + kind)
                with patch("ironshield.app.filedialog.asksaveasfilename", return_value=str(output)):
                    app.export_report(kind)
                assert "synthetic secret" not in output.read_text(encoding="utf-8")
            original = target.read_bytes()
            with patch("ironshield.app.filedialog.asksaveasfilename", return_value=str(target)):
                try:
                    app.export_report("json")
                except ValueError:
                    pass
                else:
                    raise AssertionError("Desktop export accepted an input-file overwrite")
            assert target.read_bytes() == original
            result = {"desktop_policy": True, "separate_watcher_scanner": True,
                      "three_redacted_export_formats": True, "input_overwrite_refused": True,
                      "scheduled_collection": False}
            (ROOT / "validation/reliability-2026-09-20/desktop-smoke.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            print("Desktop policy, separate watcher scanner, redacted exports and overwrite refusal verified.")
        finally:
            app.watcher.stop()
            app.destroy()


if __name__ == "__main__":
    main()
