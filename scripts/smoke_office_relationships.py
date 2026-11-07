"""Verify packaged Office classifications using inert local fixtures only."""
import json
import os
from pathlib import Path
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
work = ROOT / "build/office-relationships/smoke"
work.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, IRONSHIELD_HOME=str(work / "app-data"))
base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def xml(kind, target):
    return ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="r1" Type="{base}{kind}" TargetMode="External" Target="{target}"/>'
            '</Relationships>')


fixtures = {
    "hyperlink.docx": xml("hyperlink", "https://example.invalid/help"),
    "template.docx": xml("attachedTemplate", "https://example.invalid/template.dotm"),
    "launch-link.docx": xml("hyperlink", "file:///not-executed.cmd"),
    "malformed.docx": "<Relationships><unfinished",
    "entities.docx": '<!DOCTYPE Relationships SYSTEM "file:///not-read">' + xml("hyperlink", "https://example.invalid/help"),
    "utf16-template.docx": ('<?xml version="1.0" encoding="UTF-16"?>' + xml("attachedTemplate", "https://example.invalid/template.dotm")).encode("utf-16"),
}
fixtures["mixed.docx"] = xml("attachedTemplate", "https://example.invalid/template.dotm").replace(
    "</Relationships>", f'<Relationship Id="r2" Type="{base}hyperlink" TargetMode="External" Target="https://example.invalid/help"/></Relationships>')
for name, contents in fixtures.items():
    with zipfile.ZipFile(work / name, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/_rels/document.xml.rels", contents)

results = {}
for executable in ("IronShieldCLI.exe", "IronShield.exe"):
    output = work / (executable + ".json")
    completed = subprocess.run([
        str(ROOT / "dist/scanner-accuracy/IronShield" / executable), "scan",
        *(str(work / name) for name in fixtures), "--no-recursive", "--output", str(output),
    ], env=env, capture_output=True, text=True, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    if completed.returncode:
        raise RuntimeError(completed.stderr or completed.stdout)
    findings = json.loads(output.read_text(encoding="utf-8"))["summary"]["findings"]
    by_name = {Path(f["path"]).name: f for f in findings}
    assert len(by_name) == len(fixtures)
    for name, finding in by_name.items():
        codes = {r["code"] for r in finding["reasons"]}
        assert not finding["error"], finding
        if name == "hyperlink.docx":
            assert finding["risk_score"] == 0 and "office_hyperlink" in codes, finding
            assert finding["inspection_status"] == "completed", finding
        elif name in {"malformed.docx", "entities.docx"}:
            assert finding["inspection_status"] == "partial" and "archive_unreadable" in codes, finding
        else:
            assert finding["risk_score"] >= 28 and "office_external_relationship" in codes, finding
            if name == "mixed.docx":
                assert "office_hyperlink" in codes, finding
    results[executable] = {name: {key: f[key] for key in ("risk_score", "inspection_status", "verdict")} for name, f in by_name.items()}
(ROOT / "validation/office-relationships/package-smoke.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
print(json.dumps(results, indent=2))
