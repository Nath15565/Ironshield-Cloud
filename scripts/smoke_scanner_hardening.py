"""Packaged scans of harmless fixtures; no fixture commands are executed."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    work = ROOT / "build/scanner-accuracy/hardening-smoke"
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, IRONSHIELD_HOME=str(work / "app-data"))
    unrelated = work / "unrelated.bin"
    unrelated.write_bytes(b"bitsadmin\x00certutil\x00https://example.invalid/help")
    pattern = work / "inert-command.txt"
    pattern.write_text("mshta.exe https://example.invalid/test", encoding="utf-8")
    oversized = work / "oversized.zip"
    with oversized.open("wb") as handle:
        handle.seek(64 * 1024 * 1024)
        handle.write(b"0")
    results = {}
    for executable in ("IronShieldCLI.exe", "IronShield.exe"):
        output = work / (executable + ".json")
        run = subprocess.run([
            str(ROOT / "dist/scanner-accuracy/IronShield" / executable), "scan", str(unrelated),
            str(pattern), str(oversized), "--output", str(output),
        ], env=env, capture_output=True, text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        if run.returncode:
            raise RuntimeError(run.stderr or run.stdout)
        findings = json.loads(output.read_text(encoding="utf-8"))["summary"]["findings"]
        items = {Path(item["path"]).name: item for item in findings}
        assert items[unrelated.name]["risk_score"] < 25
        assert any(reason["code"] == "living_off_land_chain" for reason in items[pattern.name]["reasons"])
        assert items[oversized.name]["inspection_status"] == "partial"
        assert any(reason["code"] == "archive_input_size_limit" for reason in items[oversized.name]["reasons"])
        results[executable] = {name: {key: item[key] for key in ("risk_score", "inspection_status", "verdict")} for name, item in items.items()}
    (ROOT / "validation/scanner-hardening/package-smoke.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
