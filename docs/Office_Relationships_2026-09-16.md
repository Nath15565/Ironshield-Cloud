# Office relationship classification — 2026-09-16

Follow-up: [Roblox format context and origin clarification](Roblox_Context_2026-09-16.md) adds cache version 10 and explicit Roblox coverage limits. The results below describe the preceding pass.

The remaining document warning in the ordinary-use trial came from three HTTPS hyperlinks in `IronShield_Current_Capability_and_Usage_Handbook.docx`. The previous rule treated every external relationship as an external-content warning and, once it saw any external entry, collected other targets from the same XML file without respecting their own target mode or type.

## Behavior

Relationships are now parsed individually by type, target, and target mode. Ordinary HTTP/HTTPS/mailto hyperlinks contribute a visible `office_hyperlink` reason worth zero points. This is not a destination reputation check: links may still lead to harmful content, and no destination is opened or verified.

Templates, external images/objects/content, unknown relationship types, and unusual hyperlink targets retain the existing 28-point `office_external_relationship` warning. The hyperlink exception accepts only exact supported relationship-type URIs. It excludes file/UNC paths, launch protocols, missing hosts, credentials, malformed ports, control characters/backslashes, and recognized executable/script/macro filename extensions in decoded web paths. This is a bounded heuristic; redirects, remote responses, every encoding variant, and content behind URLs are not evaluated.

Internal targets are no longer collected just because an unrelated hyperlink exists. XML comments do not become relationship evidence. XML whitespace, namespace prefixes, escaped attributes, and UTF-16 are handled structurally. Existing macro, command, archive-child, and legacy unstructured template-marker rules remain. Finding details summarize relationship counts without copying destination URLs or embedded credentials into reports.

The parser rejects DTD/entity declarations and unexpected nesting. Malformed XML, unsupported encodings, failed entry reads, and inspection limits remain explicit zero-point coverage gaps. Evidence collected before a malformed later element is retained. Inspection is bounded to 256 KiB per relationship part, 1 MiB of total successful read bytes plus at most one sentinel byte, 64 relationship parts, and 2,048 records per part. Failed reads conservatively consume their reserved read budget. These are additional limits on the static relationship pass; normal archive inspection retains its separate limits. This is not full OOXML schema validation. The standard package namespace and legacy unnamespaced fixtures are supported.

Cache version 9 invalidates older findings so normal scans use the new classification.

## Validation

- 337 unit tests pass, including 15 new relationship regressions. They cover mixed internal/external entries, exact relationship types, templates, unusual hyperlink targets, UTF-16, XML comments, malformed XML, DTD rejection, budgets, retained earlier evidence, macros, embedded commands, and partial-inspection verdicts.
- The full release gate passes: compile checks, the three-file clean smoke corpus, and both established accuracy-fixture gates. All eight suspicious-pattern fixtures still trigger; all 21 benign fixtures remain below the warning threshold.
- The source replay scanned the same 25 files, with every SHA-256 matching the previous pass. Warnings fell **4 to 3**, partial inspections remained **3**, and there were no scan errors. Only the handbook's score changed: **28 to 0**, retaining its entropy observation, compression adjustment, and three-link context.
- The rebuilt package replay matches all 25 source findings recursively, including child findings and inspection details, excluding only observation timestamps and cache-use markers. It also reports **3 warnings, 3 partial inspections, and zero scan errors**. The source run took 10.077 seconds; the packaged run took 28.645 seconds including a separate CLI startup for each file. These are not comparable throughput benchmarks.
- Both rebuilt executables passed seven Office smoke cases: ordinary hyperlink (0), external template (28), unusual file-link target (28), malformed XML (0 with partial inspection), rejected DTD (0 with partial inspection), UTF-16 template (28), and mixed hyperlink/template (28). Existing scanner-accuracy and hardening package smoke checks also pass, including the source finding widgets' inspection-limit display. The package integrity manifest validates after the final documentation update.
- The three remaining warnings are the downloaded JAR and two Roblox assets. Their scoring was not changed in this pass. This is warning-behavior validation on a small sample without independent security labels; it does not measure false-positive rate or real-world RAT recall.

Replays read only the previously selected Downloads files. No sampled file, document, link, or embedded command is launched or quarantined. The DNO folder is outside all validation inputs.

Evidence, source replay, packaged verification logs, and source backup are under `validation/office-relationships`. The preceding preview is preserved at `validation/office-relationships/preview-before`. The original `dist/IronShield` release remains unchanged. The current unsigned preview is `dist/scanner-accuracy/IronShield/IronShield.exe`; keep its entire folder together. Verification uses isolated application data, while normal launch uses the normal IronShield profile. Full visual-layout review and clean-machine installation are outside this pass.

## Reproduce

```powershell
.\.venv-build\Scripts\python.exe -B scripts\release_gate.py
.\.venv-build\Scripts\python.exe -B validation\office-relationships\replay_trial.py
.\scripts\build_accuracy_preview.ps1
.\.venv-build\Scripts\python.exe -B scripts\smoke_office_relationships.py
.\.venv-build\Scripts\python.exe -B scripts\smoke_accuracy_preview.py
.\.venv-build\Scripts\python.exe -B scripts\smoke_scanner_hardening.py
.\.venv-build\Scripts\python.exe -B validation\office-relationships\replay_trial.py --packaged
.\.venv-build\Scripts\python.exe -B validation\office-relationships\verify_package_parity.py
```

## References

- [Microsoft Open XML hyperlink relationships](https://learn.microsoft.com/en-us/dotnet/api/documentformat.openxml.packaging.openxmlpartcontainer.addhyperlinkrelationship?view=openxml-3.0.1).
- [Microsoft attached-template relationship type](https://learn.microsoft.com/en-us/openspecs/office_standards/ms-oe376/7713efa6-b1ff-4cbd-9339-5bf9018433ac).
- [Python Expat parser callbacks and entity controls](https://docs.python.org/3/library/pyexpat.html).
