"""Live packaged Defender checks of one created harmless file; no malware execution."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield.policy import PilotPolicy


def main():
    work = ROOT / "build/defender-joint"
    target = work / "ordinary.txt"
    source = json.loads((ROOT / "validation/defender-joint/live-source.json").read_text(encoding="utf-8"))
    assert target.is_file()
    audit_path = work / "audit-policy.json"
    audit_path.write_text(json.dumps(PilotPolicy(mode="audit", managed=True, remediation_enabled=False,
                                               allowlist_changes_enabled=False).to_dict()), encoding="utf-8")
    reports = {}
    for executable in ("IronShieldCLI.exe", "IronShield.exe"):
        for mode in ("live", "audit"):
            output = ROOT / "validation/defender-joint" / f"{executable}-{mode}.json"
            command = [str(ROOT / "dist/scanner-accuracy/IronShield" / executable)]
            if mode == "audit":
                command += ["--policy", str(audit_path)]
            command += ["check-file", str(target), "--output", str(output)]
            run = subprocess.run(command, env=dict(os.environ, IRONSHIELD_HOME=str(work / (executable + "-" + mode))),
                                 capture_output=True, text=True, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
            assert run.returncode == (0 if mode == "live" else 6), (executable, mode, run.stdout, run.stderr)
            result = json.loads(output.read_text(encoding="utf-8"))
            assert result["schema"] == "ironshield.joint-check.v1"
            for key in ("sha256", "risk_score", "reasons", "inspection_status", "verdict"):
                assert result["ironshield"][key] == source["ironshield"][key], (executable, mode, key)
            if mode == "live":
                assert result["defender"]["scan_requested"] and result["defender"]["command_completed"]
                assert result["defender"]["status"] == "no_matching_detection_reported"
                assert result["file_state"] == "unchanged"
            else:
                assert not result["defender"]["scan_requested"]
                assert result["defender"]["status"] == "policy_blocked"
            reports[f"{executable}/{mode}"] = {"exit": run.returncode, "status": result["defender"]["status"],
                                                       "sha256": result["ironshield"]["sha256"], "summary": result["summary"]}
    (ROOT / "validation/defender-joint/package-smoke.json").write_text(json.dumps(reports, indent=2), encoding="utf-8")
    print("Both packaged entry points completed the harmless live Defender check and respected audit policy; static findings match source.")


if __name__ == "__main__":
    main()
