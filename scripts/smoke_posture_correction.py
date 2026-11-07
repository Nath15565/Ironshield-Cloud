"""Read-only packaged checks for the observed Secure Boot/LSA reporting failure."""
import json
import os
from pathlib import Path
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "validation/posture-correction-2026-09-20"


def main():
    reference = {item["setting_id"]: item for item in json.loads((OUTPUT / "live-device.json").read_text(encoding="utf-8"))}
    keys = ("device.secure_boot", "device.lsa_protection", "device.memory_integrity", "device.virtualization_based_security")
    verified = {}
    for executable in ("IronShieldCLI.exe", "IronShield.exe"):
        home = ROOT / "build/posture-correction" / ("smoke-" + uuid.uuid4().hex)
        process = subprocess.run([str(ROOT / "dist/posture-correction/IronShield" / executable),
                                  "posture", "collect", "--json"],
                                 env=dict(os.environ, IRONSHIELD_HOME=str(home)),
                                 capture_output=True, timeout=110,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        assert process.returncode in (0, 10), (process.returncode, process.stderr.decode(errors="replace"))
        result = json.loads(process.stdout)
        settings = {item["setting_id"]: item for item in result["snapshot"]["settings"]}
        for key in keys:
            for field in ("state", "value", "source"):
                assert settings[key][field] == reference[key][field], (executable, key, field, settings[key], reference[key])
        assert settings["device.secure_boot"]["value"] is True
        assert settings["device.lsa_protection"]["value"]["running"] is None
        (OUTPUT / (executable + "-posture.json")).write_text(json.dumps(result, indent=2), encoding="utf-8")
        verified[executable] = {"returncode": process.returncode,
                                "settings": {key: settings[key] for key in keys},
                                "complete": result["complete"],
                                "collection_warnings": result["collection_warnings"]}
    (OUTPUT / "package-smoke.json").write_text(json.dumps(verified, indent=2), encoding="utf-8")
    print("Both packaged entry points match fresh source readings: Secure Boot enabled; LSA runtime unknown; HVCI off; VBS configured, not running.")


if __name__ == "__main__":
    main()
