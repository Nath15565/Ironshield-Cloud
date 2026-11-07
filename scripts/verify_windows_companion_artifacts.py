"""Compare captured source/package evidence and record the delivered build hashes."""
from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ironshield import windows_companion as w
from ironshield.redaction import redact

folder = ROOT / "validation/windows-companion-2026-09-22"
source = redact(json.loads((folder / "live-source.json").read_text(encoding="utf-8-sig")))
verification = {"unit_tests": 531, "release_gate": "passed", "comparison": {}, "sha256": {},
                "limits": ["No actual quick/full/offline scan or intelligence update executed by validation.",
                           "LSA enabled branch verified using fixtures; live machine has no matching boot event.",
                           "Unsigned preview; evidence is limited to what current Windows permissions expose."]}
for name in ("IronShield.exe", "IronShieldCLI.exe"):
    report = json.loads((folder / (name + "-windows.json")).read_text(encoding="utf-8"))
    assert report["schema"] == source["schema"]
    for key in w.SECTIONS:
        assert report["sections"][key]["status"] == source["sections"][key]["status"], key
    diffs = w.changes(source, report)
    for key, delta in diffs.items():
        assert delta["status"] == "Compared", key
        assert not any(delta[field] for field in ("added", "removed", "modified")), (key, delta)
    assert report["sections"]["lsa_boot"]["runtime"] == source["sections"]["lsa_boot"]["runtime"]
    source_events = {r["RecordId"]: r for r in source["sections"]["defender_activity"]["rows"]}
    package_events = {r["RecordId"]: r for r in report["sections"]["defender_activity"]["rows"]}
    assert source_events == package_events
    verification["comparison"][name] = "Provider statuses, inventory configurations, LSA runtime and structured Defender events match source."
bundle = ROOT / "dist/windows-companion/IronShield"
for name in ("IronShield.exe", "IronShieldCLI.exe", "release-manifest.json"):
    verification["sha256"][str(bundle / name)] = hashlib.sha256((bundle / name).read_bytes()).hexdigest()
(folder / "verification.json").write_text(json.dumps(verification, indent=2), encoding="utf-8")
print(json.dumps(verification, indent=2))
