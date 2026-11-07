"""Render shareable charts from recorded evidence; does not rerun scans or alter scores."""
import csv
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build/chart-tools"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = ROOT / "share/ironshield-progress-2026-09-16"
OUT.mkdir(parents=True, exist_ok=True)
before = [json.loads(p.read_text(encoding="utf-8"))["summary"]["findings"][0]
          for p in sorted((ROOT / "validation/ordinary-use").glob("file-*.json"))]
after = json.loads((ROOT / "validation/roblox-context/packaged/scan-results.json").read_text(encoding="utf-8"))["scan"]["findings"]
assert len(before) == len(after) == 25
current = {Path(f["path"]).name: f for f in after}
rows = []
for old in before:
    name = Path(old["path"]).name
    new = current[name]
    assert old["sha256"] == new["sha256"]
    rows.append(dict(file=name, before=old["risk_score"], after=new["risk_score"],
                     before_inspection=old["inspection_status"], after_inspection=new["inspection_status"], sha256=new["sha256"]))

test_counts = [268, 287, 304]
for stage in ("scoring-context", "office-relationships", "roblox-context"):
    log = (ROOT / f"validation/{stage}/release-gate.txt").read_text(encoding="utf-8")
    assert "Release gate passed." in log
    test_counts.append(int(re.search(r"Ran (\d+) tests", log).group(1)))
assert test_counts == [268, 287, 304, 322, 337, 347]
original_report = (ROOT / "docs/Scanner_Accuracy_2026-09-16.md").read_text(encoding="utf-8")
assert "| Unit tests passing | 268 | 287 |" in original_report
assert "304 unit tests passed" in (ROOT / "docs/Scanner_Hardening_2026-09-16.md").read_text(encoding="utf-8")

fixture_metrics = {}
for state in ("before", "after"):
    parts = [json.loads((ROOT / f"validation/scanner-accuracy/{state}-{split}.json").read_text(encoding="utf-8"))["metrics"]
             for split in ("development", "holdout")]
    fixture_metrics[state] = {key: sum(p[key] for p in parts) for key in ("benign_count", "benign_flagged", "pattern_count", "patterns_flagged", "malicious_count")}
assert fixture_metrics["before"]["benign_flagged"] == 13
assert fixture_metrics["after"]["benign_flagged"] == 0
assert fixture_metrics["after"]["patterns_flagged"] == 8
trial_before = json.loads((ROOT / "validation/ordinary-use/metrics.json").read_text())
trial_after = json.loads((ROOT / "validation/roblox-context/packaged/comparison.json").read_text())["metrics"]
assert (trial_before["review"], trial_after["review"], trial_before["partial"], trial_after["partial"]) == (14, 1, 3, 7)

with (OUT / "all-file-scores.csv").open("w", newline="", encoding="utf-8-sig") as handle:
    writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
stages = ["Pre-work baseline", "Accuracy", "Hardening", "Compression", "Office", "Roblox"]
(OUT / "chart-data.json").write_text(json.dumps(dict(date="2026-09-16", files=rows,
    unit_tests=dict(zip(stages, test_counts)), fixtures=fixture_metrics,
    ordinary_trial={"before":trial_before,"after":trial_after},
    limitations=["File-score baseline is the ordinary-use trial after the first two passes; test baseline precedes all five passes.",
                 "Scores are heuristic risk points, not probabilities. Lower scores do not establish safety.",
                 "Ordinary-use sample has no independently verified security labels. No verified malware evaluated.",
                 "Synthetic fixtures were authored in this development exercise and are not an independent detection benchmark."]), indent=2), encoding="utf-8")

BG, PANEL, TEXT, MUTED = "#0b1422", "#142235", "#f1f5fa", "#a8b7ca"
BEFORE, AFTER, GRID = "#edb66b", "#5cdeca", "#2a3c53"
plt.rcParams.update({"font.family":"DejaVu Sans", "text.color":TEXT, "axes.labelcolor":MUTED,
    "xtick.color":MUTED, "ytick.color":TEXT, "axes.edgecolor":GRID, "svg.fonttype":"none"})

def text(fig, x, y, value, size=11, color=TEXT, weight="normal", **kwargs):
    return fig.text(x, y, value, fontsize=size, color=color, fontweight=weight, **kwargs)

def bars(fig, bounds, selected, label_size=10.5):
    ax = fig.add_axes(bounds, facecolor=BG)
    y = list(range(len(selected)))
    ax.barh([i-.17 for i in y], [r["before"] for _,r in selected], height=.29, color=BEFORE)
    ax.barh([i+.17 for i in y], [r["after"] for _,r in selected], height=.29, color=AFTER)
    for i, (_, r) in enumerate(selected):
        ax.text(r["before"]+1.2, i-.17, str(r["before"]), va="center", fontsize=10, color=BEFORE)
        ax.text(r["after"]+1.2, i+.17, str(r["after"]), va="center", fontsize=10, color=AFTER)
    ax.set_yticks(y, [label + (" *" if row["after_inspection"] == "partial" else "") for label,row in selected], fontsize=label_size)
    ax.invert_yaxis()
    ax.set_xlim(0,109)
    ax.set_xticks([0,25,50,75,100])
    ax.axvline(25, color=MUTED, linewidth=1, linestyle=(0,(4,4)), alpha=.75, zorder=0)
    ax.xaxis.grid(True, color=GRID, linewidth=.6, alpha=.5)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0, pad=10)
    for spine in ax.spines.values(): spine.set_visible(False)
    ax.set_xlabel("Risk points (0–100)  •  Dashed line: review threshold of 25", fontsize=10, labelpad=10)
    return ax

by_name = {r["file"]:r for r in rows}
selection = [
    ("ASUS DriverHub installer", "ASUS-DriverHub-Installer.exe"),
    ("Chrome installer", "ChromeSetup.exe"),
    ("Discord installer", "DiscordSetup.exe"),
    ("Minecraft mod archive", "mods.zip"),
    ("Clumps Minecraft mod", "Clumps-fabric-26.2-26.2.1.jar"),
    ("Fex (2) Roblox model", "Fex (2).rbxm"),
    ("Fex Roblox model", "Fex.rbxm"),
    ("IronShield handbook", "IronShield_Current_Capability_and_Usage_Handbook.docx"),
    ("Downloaded JPEG image", "images.jpg"),
    ("PNG screenshot", "Screenshot 2026-08-07 234318.png"),
]
fig = plt.figure(figsize=(12,13.5), facecolor=BG)
text(fig,.06,.957,"IRONSHIELD",size=29,weight="bold")
text(fig,.06,.927,"BEFORE / AFTER",size=17,color=AFTER,weight="bold")
text(fig,.94,.959,"16 SEPTEMBER 2026",size=10,color=MUTED,ha="right")
text(fig,.94,.931,"Recorded validation across five passes",size=11,color=MUTED,ha="right")
cards = [("REVIEW WARNINGS", "14 → 1", "Same 25 files; trial → current"),
         ("PASSING UNIT TESTS", "268 → 347", "+79 tests across all five passes"),
         ("PARTIAL INSPECTIONS", "3 → 7", "Four model coverage gaps now disclosed")]
for i,(label,number,caption) in enumerate(cards):
    x = .06 + i*.3
    fig.add_artist(FancyBboxPatch((x,.805),.28,.094,boxstyle="round,pad=0.009,rounding_size=0.012",
                                 transform=fig.transFigure,facecolor=PANEL,edgecolor=PANEL,zorder=0))
    text(fig,x+.014,.874,label,size=9,color=MUTED,weight="bold")
    text(fig,x+.014,.838,number,size=24,weight="bold",color=AFTER if i<2 else TEXT)
    text(fig,x+.014,.813,caption,size=8.1,color=MUTED)
text(fig,.06,.763,"FILE SCORES",size=14,weight="bold")
text(fig,.06,.742,"10 examples from the same 25 hash-matched files",size=10.5,color=MUTED)
text(fig,.70,.761,"● Before trial fixes",size=10,color=BEFORE)
text(fig,.86,.761,"● Current",size=10,color=AFTER)
bars(fig,[.29,.347,.65,.377],[(label,by_name[name]) for label,name in selection])
text(fig,.06,.294,"* Current inspection is limited. Roblox properties/scripts have not been decoded.",size=9.5,color=MUTED)
text(fig,.06,.272,"File-score baseline: after the accuracy and hardening passes, before the three later fixes.",size=9.2,color=MUTED)
text(fig,.06,.235,"PASSING UNIT TESTS",size=14,weight="bold")
text(fig,.94,.236,"Baseline precedes all five passes",size=9.5,color=MUTED,ha="right")
ax = fig.add_axes([.10,.123,.80,.084],facecolor=BG)
ax.plot(range(6),test_counts,color=AFTER,linewidth=2.2,marker="o",markersize=6)
ax.fill_between(range(6),test_counts,color=AFTER,alpha=.06)
ax.set_ylim(0,410)
ax.set_xlim(-.15,5.15)
ax.set_yticks([0,200,350],labels=["0","200","350"],fontsize=8)
ax.set_xticks(range(6),["Baseline","Accuracy","Hardening","Compression","Office","Roblox"],fontsize=9)
ax.yaxis.grid(True,color=GRID,linewidth=.5)
for i,v in enumerate(test_counts): ax.text(i,v+25,str(v),ha="center",fontsize=11,fontweight="bold")
for spine in ax.spines.values(): spine.set_visible(False)
ax.tick_params(length=0)
text(fig,.06,.076,"BENIGN FIXTURES FLAGGED   13/21 → 0/21",size=10.5,weight="bold")
text(fig,.94,.076,"INERT PATTERNS FLAGGED   8/8 → 8/8",size=10.5,weight="bold",ha="right")
text(fig,.06,.049,"Lower scores do not prove safety. Small local samples; synthetic fixtures are not an independent benchmark.",size=9,color=MUTED)
text(fig,.06,.030,"No verified malware evaluated. Real-world RAT detection remains unmeasured.",size=10,color=TEXT,weight="bold")
fig.savefig(OUT / "ironshield-before-after.png",dpi=180,facecolor=BG)
fig.savefig(OUT / "ironshield-before-after.svg",facecolor=BG)
plt.close(fig)

labels = {name:label for label,name in selection}
labels.update({
    "CPRJ _ FPRP List of SFX Asset IDs for.docx":"SFX asset-ID document",
    "Fex (1).rbxm":"Fex (1) Roblox model", "Fex (3).rbxm":"Fex (3) Roblox model",
    "IronShield_First_Release_Guide.docx":"IronShield release guide",
    "IronWatch_Project_Documentation.docx":"IronWatch documentation",
    "MalwareDetector_App_Guide (1).docx":"MalwareDetector guide (1)",
    "MalwareDetector_App_Guide.docx":"MalwareDetector guide",
    "MalwareDetectorV3_Project_Update.docx":"MalwareDetector V3 update",
    "NewBGS_Discord_Bot_User_Guide.docx":"Discord bot user guide",
    "quality_restoration_20260901140624835.jpg":"Restored JPEG image",
})
fig = plt.figure(figsize=(12,16),facecolor=BG)
text(fig,.06,.965,"IRONSHIELD / ALL 25 FILES",size=24,weight="bold")
text(fig,.06,.937,"Ordinary-use trial → current  •  16 September 2026  •  All file hashes match",size=11,color=MUTED)
text(fig,.70,.908,"● Before trial fixes",size=10,color=BEFORE)
text(fig,.86,.908,"● Current",size=10,color=AFTER)
all_selected = [(labels.get(r["file"],"Server retention CSV" if r["file"].endswith(".csv") else r["file"]),r) for r in rows]
bars(fig,[.30,.115,.64,.77],all_selected,label_size=10.5)
text(fig,.06,.064,"* Current inspection limited. Lower risk points do not establish file safety.",size=11,color=MUTED)
text(fig,.06,.042,"Scores begin after the first two passes. No independently verified malware was evaluated.",size=10,color=MUTED)
fig.savefig(OUT / "ironshield-all-25-files.png",dpi=160,facecolor=BG)
plt.close(fig)
(OUT / "README.md").write_text('''# IronShield validation charts — 16 September 2026

- `ironshield-before-after.png`: shareable overview with ten selected file examples, all-sample warning/coverage counts, and the complete unit-test progression.
- `ironshield-before-after.svg`: editable vector version (text remains text).
- `ironshield-all-25-files.png`: full file-score comparison.
- `all-file-scores.csv`: exact filenames, scores, inspection status, and hashes.
- `chart-data.json`: source metrics and chart data.

## Reading the chart

File scores compare the original 25-file ordinary-use trial (after the first two passes) with the latest packaged replay. Unit-test counts compare the pre-work baseline and each of the five passes. Those are intentionally different baselines. The latest output has one review warning and seven partial inspections; counts can overlap. Four newly disclosed Roblox coverage gaps account for the increase from three partial inspections to seven. Zero/low scores do not mean safe.

The summary includes ten selected examples, not the full distribution; the second PNG and CSV include all 25. Scores are heuristic points, not percentages or probabilities. No file was changed between the two recorded scans (all SHA-256 hashes match). The ordinary-use files lack independently verified security labels. No verified malicious sample was evaluated. The synthetic fixtures were authored in this development exercise, with no independent detection benchmark or measured RAT recall.

## Evidence

- Original file results: `validation/ordinary-use/file-*.json` and `metrics.json`.
- Latest results: `validation/roblox-context/packaged/scan-results.json`, `comparison.json`, and `package-parity.json`.
- Test baseline and first pass: `docs/Scanner_Accuracy_2026-09-16.md` (268 → 287).
- Hardening: `docs/Scanner_Hardening_2026-09-16.md` (304).
- Later logs: `validation/scoring-context/release-gate.txt` (322), `validation/office-relationships/release-gate.txt` (337), `validation/roblox-context/release-gate.txt` (347).
- Fixture totals: `validation/scanner-accuracy/{before,after}-{development,holdout}.json`.

Charts visualize recorded results; creating them does not rerun the scanner or tests. Reproduce with `.venv-build/Scripts/python.exe -B scripts/chart_validation_progress.py`; matplotlib is isolated under `build/chart-tools` and is not a scanner dependency.
''',encoding="utf-8")
print(json.dumps({"output":str(OUT), "files":len(rows), "tests":test_counts, "artifacts":[p.name for p in OUT.iterdir()]},indent=2))
