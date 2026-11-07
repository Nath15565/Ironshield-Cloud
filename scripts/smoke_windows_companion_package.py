"""Read-only packaged evidence collection and policy/refusal checks. No scans."""
from pathlib import Path
import json
import os
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.windows_companion import SCHEMA, SECTIONS
from ironshield.policy import PilotPolicy


def main():
    output = ROOT / "validation/windows-companion-2026-09-22"
    bundle = ROOT / "dist/windows-companion/IronShield"
    results = {}
    for executable in ("IronShield.exe", "IronShieldCLI.exe"):
        home = ROOT / "build/windows-companion" / ("package-home-" + uuid.uuid4().hex)
        home.mkdir(parents=True)
        env = dict(os.environ, IRONSHIELD_HOME=str(home))
        policy_path = home / "audit-policy.json"
        policy_path.write_text(json.dumps(PilotPolicy(mode="audit", remediation_enabled=False,
                                                    allowlist_changes_enabled=False).to_dict()))
        def run(args, code):
            process = subprocess.run([str(bundle / executable), *args], capture_output=True,
                                     env=env, timeout=340, creationflags=subprocess.CREATE_NO_WINDOW)
            assert process.returncode in code, (executable, args, process.returncode, process.stderr.decode(errors="replace"))
            assert not process.stderr.strip(), process.stderr
            return json.loads(process.stdout.decode("utf-8-sig"))
        report = run(["windows", "collect", "--json"], (0, 10))
        assert report["schema"] == SCHEMA
        assert set(report["sections"]) == set(SECTIONS)
        for section in report["sections"].values():
            assert section["status"] in {"Collected", "Partial", "Permission limited", "Unavailable", "Unsupported", "Timeout", "Malformed", "Cancelled"}
        (output / (executable + "-windows.json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
        latest = run(["windows", "latest", "--json"], (0,))
        assert latest["id"] == report["id"]
        blocked = run(["--policy", str(policy_path), "windows", "quick", "--json"], (6,))
        assert blocked["status"] == "blocked"
        offline = run(["windows", "offline", "--json"], (6,))
        assert offline["status"] == "blocked" and "restart confirmation" in offline["detail"]
        results[executable] = {"sections": {k: {"status": s["status"], "rows": len(s["rows"])}
                                             for k, s in report["sections"].items()},
                               "saved_readback": True, "audit_scan_refused": True, "unconfirmed_restart_refused": True}
    (output / "package-smoke.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
