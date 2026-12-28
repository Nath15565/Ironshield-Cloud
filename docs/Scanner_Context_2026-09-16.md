# Scanner context fixes — 2026-09-16

Follow-up: [Office relationship classification](Office_Relationships_2026-09-16.md) separates ordinary hyperlinks from external-content warnings and advances the cache to version 9. Results below describe the preceding pass.

This pass addresses the two scoring problems found in the ordinary-use trial: validly signed installers lost their intended context cap, and expected compression combined with download-origin points to create noisy warnings. The original 25-file results are preserved under `validation/ordinary-use`.

## Changes

**Verified installers:** Routine PE capability imports are now eligible for the existing 24-point installer cap. Eligibility still requires a Windows `Valid` signature, a successful PE parse, and installer context. Injection, credential-access, command-chain, and other strong reasons prevent score suppression, including when found in a child. This fixes a metadata omission in the first accuracy pass; it does not make signatures an assurance of safety.

**Expected compression:** A bounded header recognizer identifies PNG, JFIF JPEG, and ZIP content. Header structure must match; a filename extension alone cannot enable the adjustment. Recognized compression removes only the generic `high_entropy` contribution, while the original reason and raw score remain visible. Download-origin points and other evidence remain. Strong evidence prevents this adjustment. Recognized content inconsistent with supported advertised types produces a strong mismatch finding.

Recognition is scoring context, not full format validation or decoding. PNG checks its IHDR fields and CRC; JFIF checks its APP0 layout; ZIP checks its local or empty-archive header. A crafted header can satisfy these checks, and not all legitimate JPEG/ZIP variants are recognized. Unrecognized formats keep their existing scores, including Roblox assets. No image is rendered or sample executed.

Recognized ZIP containers receive the existing bounded archive inspection even under another extension, including Office documents. Macros, external relationships, suspicious children, unreadable entries, and archive limits remain reportable. An unsupported or unreadable container cannot receive the compression adjustment merely because its header resembles ZIP.

**Coverage and nesting:** Archive limits, encrypted entries, unsupported archives, and unreadable containers contribute zero risk points. They still cause explicit partial/unreadable inspection and retain the reason for the gap. Traversal paths and actual suspicious contents retain their points. Parent aggregation uses a child's adjusted score, preventing a suppressed raw context score from returning through the parent. A low score with an inspection gap still displays an inspection-limited verdict.

Cache version 8 forces old findings to be rescanned under the revised policy. Existing archive input, expansion, recursion, entry, count, and time safeguards remain in place.

## Ordinary-use replay

Both the source and rebuilt-package replays inspected exactly the same 25 individually selected files in the Downloads folder (shown as `C:\Users\Example\Downloads`). Every whole-file SHA-256 matched the original trial. Review warnings fell from **14 to 4**; **all 3 partial inspections remained**, with zero scan errors. The source run took 9.441 seconds; the packaged run took 26.618 seconds including a separate CLI startup for each file, so these are not comparable throughput benchmarks.

| Example | Before | After | Inspection after |
| --- | ---: | ---: | --- |
| ASUS DriverHub installer | 46 | 24 | Completed |
| Chrome installer | 38 | 24 | Partial |
| Discord installer | 76 | 24 | Partial |
| Downloaded JFIF image | 40 | 20 | Completed |
| PNG screenshot | 20 | 0 | Completed |
| Mod ZIP | 100 | 20 | Partial |

The four remaining review warnings concern a downloaded JAR (38), two unrecognized Roblox assets (40 each), and an Office document with an external relationship (28). Their evidence is retained for separate review. These files do not have independently established security labels; this small local replay measures warning behavior, not false-positive rate, malware detection, or RAT recall. No real malware corpus was used.

The replay rejects paths outside the explicit Downloads parent and checks for reparse points before scanning. It never enumerates or scans drive D, including the off-limits DNO folder. Files are read without launching or quarantining them. App data is isolated under `build/scoring-context/app-data`.

## Verification and artifacts

- 322 unit tests pass, including 18 added regressions. They cover signature eligibility, strong-evidence retention, content/extension mismatches, unrecognized image-like files, ZIP inspection under other names, Office macros, zero-point archive gaps, and adjusted child aggregation.
- The release gate passes: compile checks, the three-file clean smoke corpus, and both existing accuracy-fixture gates. The existing eight suspicious-pattern fixtures continue to trigger and all 21 benign fixtures remain below the warning threshold. These are synthetic/static-pattern checks, not live malware testing.
- Both rebuilt executables pass the existing accuracy and hardening smoke checks: a harmless script scores 18, an unsupported archive scores 0 with partial inspection, the Microsoft-signed command processor scores 8 with a valid signature, unrelated utility strings score 0, an inert connected command pattern scores 30, and an oversized archive scores 0 with partial inspection. No sampled commands are executed. Source finding widgets also retain the inspection-limited row and details.
- The packaged 25-file replay matches the source findings recursively, including scores, reasons, adjustments, profiles, signatures, child findings, and inspection details. Only observation timestamps and cache-use markers are excluded from parity comparison. `validation/scoring-context/package-parity.json` records the result.
- The final package integrity manifest validates after the documentation update.
- Source results, exact per-file comparisons, replay script, release-gate log, and the source backup are under `validation/scoring-context`.
- The preceding preview is preserved at `validation/scoring-context/preview-before`; the original `dist/IronShield` release is unchanged.

The unsigned preview is `dist/scanner-accuracy/IronShield/IronShield.exe`. Keep the whole folder together. Normal launch uses normal IronShield application data; verification runs use isolated data directories. Packaged replay and smoke results are recorded alongside the validation artifacts. A clean-machine installation and full visual-layout review are outside this pass.

## Reproduce

```powershell
.\.venv-build\Scripts\python.exe -B scripts\release_gate.py
.\.venv-build\Scripts\python.exe -B validation\scoring-context\replay_trial.py
.\scripts\build_accuracy_preview.ps1
.\.venv-build\Scripts\python.exe -B scripts\smoke_accuracy_preview.py
.\.venv-build\Scripts\python.exe -B scripts\smoke_scanner_hardening.py
.\.venv-build\Scripts\python.exe -B validation\scoring-context\replay_trial.py --packaged
.\.venv-build\Scripts\python.exe -B validation\scoring-context\verify_package_parity.py
```

## Format references

Header layouts are based on the [W3C PNG chunk specification](https://www.w3.org/TR/PNG-Chunks), [JFIF 1.02 specification](https://www.w3.org/Graphics/JPEG/jfif.pdf), and [PKWARE ZIP format specification](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT). The recognizer intentionally implements only the bounded checks described above.
