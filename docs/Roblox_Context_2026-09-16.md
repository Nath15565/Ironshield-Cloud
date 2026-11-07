# Roblox format context and origin clarification — 2026-09-16

This pass investigated the remaining Clumps and Roblox warnings using the same hash-matched Downloads files. It did not run Minecraft, Roblox Studio, model scripts, or the JAR, and did not change any input file or origin stream.

## What the files show

All four Fex copies have an Internet-zone marker naming `cdn.discordapp.com`. These are Windows metadata claims about the copies' transfer history, not authenticated authorship records. They are compatible with locally created models later shared/downloaded, but cannot reconstruct that history by themselves. IronShield's reason label now says **Internet-zone origin metadata** and explains this distinction; the metadata and its existing 20 points remain.

All four models have recognizable binary Roblox framing and compressed chunks. `Fex (1).rbxm` and `Fex (3).rbxm` have the same SHA-256. The reader sees 40 compressed chunks in each of those files and `Fex (2).rbxm`, and 328 in `Fex.rbxm`. It does not decompress or interpret those chunks.

Clumps' origin metadata names `cdn.modrinth.com`, with `modrinth.com` as referrer. The JAR contains 33 archive entries, including 16 Java class files. Its `fabric.mod.json` declares id `clumps`, name `Clumps`, and version `26.2.1`. Those observations support the user's identification of the file; this pass did not authenticate it against a publisher hash or evaluate Java bytecode behavior. Its score remains 38: runnable-file extension context plus Internet-zone context. No filename, publisher-domain, or user-history allowlist was added.

The origin provider's `Partial` status on these five files is due to query-string redaction. It is not an unreadable ZoneId: all five have parsed ZoneId 3. Full URLs and query tokens are not retained in the new investigation record.

## Scanner change and boundaries

The bounded format recognizer checks version-0 Roblox header framing, reserved fields, supported chunk names, body extents, declared class/chunk counts, one parent chunk, and the exact uncompressed end marker. It visits at most 1,024 chunks and allocates nothing based on declared decompressed lengths. Truncated, unsupported, over-budget, or inconsistent layouts do not receive this compression adjustment. A filename alone cannot qualify.

A complete recognized layout with compressed chunks can receive the existing expected-compression adjustment, removing only generic entropy points. Uncompressed models do not qualify. Strong static evidence still prevents suppression; recognized content advertised as another supported type remains reviewable. A bounded prefix cannot qualify when the actual file is longer.

This checks framing, not compressed-stream correctness or object/property semantics. Crafted chunk bodies can satisfy framing checks. It does not validate instance counts against decoded objects, identify embedded Roblox scripts, or establish safety. All `.rbxm`/`.rbxl` candidates and recognized models under other names now explicitly report that model properties and embedded script sources were not decoded or semantically inspected. XML model formats are not added in this pass.

The recognizer follows [rbx-dom's implementation documentation](https://dom.rojo.space/binary.html), which is community-maintained rather than an official Roblox compatibility guarantee. Unknown future layouts remain unrecognized. Scan cache version 10 invalidates old findings.

## Measured results

The source replay covers the same 25 files, with every SHA-256 matching the preceding package run:

| File | Previous score | Current score | Current inspection |
| --- | ---: | ---: | --- |
| Fex (1).rbxm | 20 | 20 | Partial |
| Fex (2).rbxm | 40 | 20 | Partial |
| Fex (3).rbxm | 20 | 20 | Partial |
| Fex.rbxm | 40 | 20 | Partial |
| Clumps JAR | 38 | 38 | Completed under the existing static/archive checks |

Review warnings fall **3 to 1**. Partial inspections rise **3 to 7** because the four previously undisclosed model-inspection gaps are now visible; the previous three gaps remain. There are zero scan errors. This is more accurate reporting of format context and coverage, not new Roblox script detection or a measured malware-detection rate.

All **347 unit tests** pass, including ten new checks for framing, truncation, count bounds, compression eligibility, renamed models, type mismatch, retained visible command evidence, and explicit incomplete inspection. The release gate passes, including the existing three-file clean smoke corpus and both accuracy-fixture gates: all eight suspicious-pattern fixtures still trigger and all 21 benign fixtures stay below the review threshold.

The rebuilt package replay matches all 25 source findings recursively, including child evidence and inspection details, excluding only observation timestamps and cache-use markers. It also reports **1 warning, 7 partial inspections, and zero scan errors**. The source replay took 10.034 seconds; the packaged replay took 28.768 seconds including a separate CLI startup per file, so these are not comparable throughput benchmarks. Both rebuilt executables pass the existing accuracy, archive/command hardening, and seven-case Office smoke checks. The source finding widgets retain their inspection-limit display. The final package integrity manifest validates after the documentation update.

Evidence and repeatable scripts are under `validation/roblox-context`, including `file-context.json`, source/package comparisons, logs, and a source backup. The preceding preview is preserved at `validation/roblox-context/preview-before`. The original `dist/IronShield` release is unchanged. The current unsigned preview is `dist/scanner-accuracy/IronShield/IronShield.exe`; keep the whole folder together. Normal launch uses normal app data; verification uses isolated data. The DNO folder is outside all inputs. A clean-machine installation and full visual-layout review are outside this pass.

## Reproduce

```powershell
.\.venv-build\Scripts\python.exe -B validation\roblox-context\inspect_inputs.py
.\.venv-build\Scripts\python.exe -B scripts\release_gate.py
.\.venv-build\Scripts\python.exe -B validation\roblox-context\replay_trial.py
.\scripts\build_accuracy_preview.ps1
.\.venv-build\Scripts\python.exe -B scripts\smoke_accuracy_preview.py
.\.venv-build\Scripts\python.exe -B scripts\smoke_scanner_hardening.py
.\.venv-build\Scripts\python.exe -B scripts\smoke_office_relationships.py
.\.venv-build\Scripts\python.exe -B validation\roblox-context\replay_trial.py --packaged
.\.venv-build\Scripts\python.exe -B validation\roblox-context\verify_package_parity.py
```
