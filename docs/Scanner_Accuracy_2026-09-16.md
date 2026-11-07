# Scanner accuracy pass — 2026-09-16

Follow-up: [scanner hardening](Scanner_Hardening_2026-09-16.md) supersedes the cache version and remaining local-utility false positives below. This document preserves the first pass's measurements.

This is a measured false-positive and inspection-reporting improvement, not a claim of proven RAT detection. No malware was downloaded or executed. The previous source is preserved in `validation/scanner-accuracy/source-before.zip`; the previous `dist/IronShield` bundle is preserved too. The new unsigned preview is built separately at `dist/scanner-accuracy/IronShield`.

## Results

| Evaluation | Before | After |
| --- | ---: | ---: |
| Benign development fixtures flagged | 7 / 12 | 0 / 12 |
| Benign reserved fixtures flagged | 6 / 9 | 0 / 9 |
| Suspicious-pattern fixtures flagged | 8 / 8 | 8 / 8 |
| Explicit synthetic inspection gaps reported | Coverage field absent | 3 / 3 |
| Local Microsoft-signed reference utilities flagged | 6 / 12 | 2 / 12 |
| Unit tests passing | 268 | 287 |

The original three-file clean smoke corpus also passes. Compilation and both fixture regression gates pass.

Both packaged entry points passed smoke scans in an isolated app-data directory: a harmless PowerShell script scored 18, an unsupported archive reported partial inspection, and `cmd.exe` reported Valid Microsoft signing with score 8. Source Tk widgets were exercised to check the result row and detail text. Package integrity hashes validate. No visual layout review or clean-machine installation test was performed. Evidence is saved in `validation/scanner-accuracy/package-smoke.json`.

The 21 benign fixtures cover ordinary scripts, modules, configuration, documents, and simple archives. The eight suspicious fixtures contain inert strings representing download/execution, shortcut, and Office patterns; they are not functional malware samples. Reserved cases were fixed before scoring edits, but authored in this same development exercise, so they are not an independent benchmark. Existing tests additionally retain encoded-command, synthetic PE injection, archive, signature, and scoring-cap checks.

The 12 local reference files were accepted only after a direct Authenticode check returned Valid with a Microsoft signer, then pinned by SHA-256. This is a reasonable benign reference assumption, not independent malware ground truth. No binaries are copied into the corpus. Windows updates can change the files; the evaluator then refuses to silently reuse their labels. The reference sample is small and was used during tuning, not held out.

Both before/after evaluations disable signature checks and suspicious-path scoring for reproducibility, and never supply benign labels as known-clean score exemptions. The reports are controlled static-rule measurements, not full default-configuration download-folder measurements. Live publisher verification was checked separately against `C:/Windows/System32/cmd.exe`.

## What changed

- Script type and suspicious extension retain both evidence labels, but contribute only the strongest weight. An ordinary `.ps1` now has raw score 34 and adjusted score 18 instead of 34. Other context can still increase its score; it is not allowlisted.
- Generic networking, registry/service, and debugger import capabilities contribute eight context points together. Injection and credential-access import clusters retain the stronger warning. Valid signatures do not suppress these warnings.
- The Windows publisher-verification invocation now passes the literal path correctly, isolates the Windows PowerShell module environment, and refreshes memoized results when file size or modification time changes. Unknown verification outcomes remain unknown.
- Results expose inspection status, limitations, and a user-facing verdict in JSON, the desktop finding list/details, and exported reports. Unreadable files are Unknown, not Clean. Prefix truncation, unsupported/encrypted archives, archive limits, and signature failures are disclosed. Nested inspection gaps survive parent-archive reporting without automatically becoming suspicious contents.
- `.7z` and `.rar` are explicitly recognized as archive candidates, so unsupported contents are reported as a gap.
- The clean-corpus validator no longer passes an empty or incompletely inspected corpus, and reports the actual maximum score even below the warning threshold.
- Cache version 6 discards earlier scan results so the new policy and coverage information take effect on rescanning. Historical evidence is not rewritten.

“Completed” means the configured bounded static checks finished. It does not mean every possible behavior was analyzed, nor that the file is safe. Existing internal numeric risk categories remain for compatibility; use `verdict` and `inspection_status` alongside them.

## Remaining accuracy limits

`netstat.exe` and `bitsadmin.exe` still trigger the broad living-off-the-land string rule. These false alarms are recorded, not allowlisted away. Ordinary downloaded scripts can still cross the review threshold when origin and location context accumulate. Encoded-command and document-marker rules also need broader benign evaluation. The next tuning pass should distinguish connected command behavior from unrelated embedded strings, with matched malicious and benign controls.

There were zero independently verified malicious samples in this evaluation. Malicious recall is explicitly null in the reports; eight successful pattern checks must not be presented as a 100% RAT detection rate. Real installers, game mods, packed software, and legitimate remote-support binaries still need representative evaluation, alongside safely isolated and independently labelled threat samples. This preview remains a companion to Defender.

## Reproduce

```powershell
.\.venv-build\Scripts\python.exe scripts\release_gate.py
.\.venv-build\Scripts\python.exe scripts\evaluate_scanner.py validation\scanner-accuracy\local-reference.json --baseline validation\scanner-accuracy\before-local-reference.json --output validation\scanner-accuracy\after-local-reference.json
.\scripts\build_accuracy_preview.ps1
.\.venv-build\Scripts\python.exe scripts\smoke_accuracy_preview.py
```

The release gate includes both development and reserved fixture regressions. Evaluation JSON includes per-file scores, reason codes, label provenance, SHA-256, inspection coverage, and metrics grouped by split and file type. The evaluator supports hash-pinned external files with explicit provenance for later expansion. Suspicious-pattern fixtures and verified malicious labels are counted separately.

For the preview, launch `dist/scanner-accuracy/IronShield/IronShield.exe`. Keep the entire folder together. It uses the normal application data location when launched normally; packaged smoke checks use an isolated `IRONSHIELD_HOME`. This preview is unsigned and retains the project’s 0.4.0 version metadata; distinguish it by its preview folder and release hashes.
