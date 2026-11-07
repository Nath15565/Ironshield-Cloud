"""Exercise source widgets and both packaged entry points with harmless inputs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> None:
    work = ROOT / "build/scanner-accuracy/smoke"
    work.mkdir(parents=True, exist_ok=True)
    os.environ["IRONSHIELD_HOME"] = str(work / "app-data")
    script = work / "hello.ps1"
    script.write_text("Write-Host 'hello'\n", encoding="utf-8")
    archive = work / "unsupported.7z"
    archive.write_text("Harmless unsupported archive fixture", encoding="utf-8")
    results = {}
    for executable in ("IronShieldCLI.exe", "IronShield.exe"):
        output = work / (executable + ".json")
        completed = subprocess.run([
            str(ROOT / "dist/scanner-accuracy/IronShield" / executable), "scan",
            str(script), str(archive), "C:/Windows/System32/cmd.exe", "--output", str(output),
        ], capture_output=True, text=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        if completed.returncode:
            raise RuntimeError(completed.stderr or completed.stdout)
        findings = json.loads(output.read_text(encoding="utf-8"))["summary"]["findings"]
        by_name = {Path(item["path"]).name: item for item in findings}
        assert by_name["hello.ps1"]["risk_score"] == 18, by_name
        assert by_name["unsupported.7z"]["inspection_status"] == "partial", by_name
        assert by_name["cmd.exe"]["signature_status"] == "Valid", by_name
        assert by_name["cmd.exe"]["risk_score"] < 25, by_name
        results[executable] = {name: {key: item[key] for key in ("risk_score", "verdict", "inspection_status", "signature_status")} for name, item in by_name.items()}

    from ironshield.app import IronShieldApp
    app = IronShieldApp()
    try:
        app.withdraw()
        finding = app.scanner.scan_file(archive, use_cache=False)
        app._populate_findings(app.findings_tree, [finding])
        item = app.findings_tree.get_children()[0]
        app.findings_tree.selection_set(item)
        app._show_selected_finding()
        app.update_idletasks()
        assert app.findings_tree.item(item, "values")[0] == "Inspection limited"
        assert "Inspection limits" in app.reason_text.get("1.0", "end")
        results["source_widgets"] = "Finding row and details display limited inspection. No visual layout review performed."
    finally:
        app.destroy()
    result_path = ROOT / "validation/scanner-accuracy/package-smoke.json"
    result_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
