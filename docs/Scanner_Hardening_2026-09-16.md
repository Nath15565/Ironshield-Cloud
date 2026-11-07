# Scanner hardening — 2026-09-16

Follow-up: [installer and compression scoring fixes](Scanner_Context_2026-09-16.md) adds cache version 8 and expands zero-point coverage reporting. The measurements below describe this earlier pass.

This follow-up fixes configuration-sensitive cache reuse, limits archive input reads, and narrows command-chain heuristics. It builds on the first scanner accuracy preview. No actual malware was used, and no inspected command strings were executed.

## Changes and boundaries

**Cache:** Cache version 7 records a SHA-256 fingerprint of every field in `ScannerConfig`, including nested archive limits and known-clean hashes. Fingerprints are recomputed for each file because configuration is mutable; set ordering is normalized. Different inspection settings force a fresh scan, even across scanner instances sharing a cache. A known-clean scoring exemption cannot leak into a normal scan through cached results. If configuration changes while a file is being scanned, that result is not cached. This remains a stat-based cache: it does not independently rehash every unchanged file or track external certificate trust/revocation changes.

**Archives:** `ArchiveLimits.max_input_size` defaults to 64 MiB. Oversized archive input is rejected before opening it for container inspection. Accepted input is read in chunks, capped at the limit plus one byte to detect growth after the size check. Cancellation and the existing time budget are checked between chunks. In-memory archive inspection applies the same input limit. The input-size gap contributes zero risk points; it means inspection is incomplete, not that a large archive is malicious. Whole-file SHA-256 hashing still streams the original file before container inspection, and the separately bounded static prefix is still checked.

TAR entries are processed lazily instead of enumerating the whole archive first. Unsupported ZIP entry compression and unreadable Office relationships are reported as coverage gaps; other successfully inspected ZIP entries retain their findings. Existing expanded-size, entry-size, count, recursion, and time limits remain in place. These are bounded inspection safeguards, not a strict process-memory ceiling: library metadata allocation still has overhead, nested expanded-size budgets are per container, and a single blocking read/parser operation is not forcibly interrupted by the cooperative timer.

**Command chains:** Script execution/download evidence must occur in the same extracted text unit. Binary strings separated by non-text bytes are kept separate. Script lines are joined only for explicit caret/backtick continuations; decoded PowerShell commands are inspected independently. Marker matching respects identifier boundaries. The living-off-the-land rule now requires a recognized utility plus relevant command arguments, rather than treating any utility-name mention as a download indicator. For example, `bitsadmin /?` is no longer a chain, while its transfer syntax with a remote URL is still flagged. Legitimate administrative commands using the same syntax may still trigger.

This is a bounded text heuristic, not a shell interpreter or control/data-flow analyzer. Variable-built commands, unusual quoting, indirect execution, and obfuscation remain limitations. Shortcut and Office-specific rules retain their separate heuristics. A missed text pattern is never evidence that a file is safe.

## Verification

- 304 unit tests passed (287 before this follow-up).
- Added 17 regression tests covering changed settings, shared on-disk cache, known-clean cache isolation, size checks before archive opening, files growing during reads, cancellation, timeout, lazy TAR iteration, unsupported ZIP entries, unrelated binary strings, argument-aware commands, UTF-16 strings, script continuations, and decoded PowerShell.
- Compile checks, the three-file clean smoke corpus, and both existing accuracy-fixture release gates pass.
- All eight existing suspicious-pattern fixtures still trigger; all 21 benign fixtures remain below the warning threshold.
- All 12 hash-pinned Microsoft-signed local reference utilities now fall below the warning threshold (2 were flagged after the previous pass; 6 before the first pass). These files were used during tuning and are not an independent holdout set.
- No verified malicious corpus was evaluated. Real-world RAT recall remains unmeasured.
- Both rebuilt executables passed packaged smoke scans: unrelated utility-name strings scored 0; the connected inert command pattern scored 30; a 64 MiB-plus-one-byte archive scored 0 with partial inspection and an explicit input-size limit. Existing benign-script, unsupported-archive, and live Microsoft-signature smoke checks also passed. Package integrity hashes validate. Source finding widgets were exercised; no visual layout review or clean-machine installation test was performed.

Reports and the pre-change source snapshot are under `validation/scanner-hardening`. The previous preview is preserved in `validation/scanner-hardening/preview-before`; the original `dist/IronShield` release is unchanged. The rebuilt unsigned preview is `dist/scanner-accuracy/IronShield/IronShield.exe`. Keep its entire folder together. Normal launch uses the normal IronShield application data; smoke checks use an isolated data directory.

## Reproduce

```powershell
.\.venv-build\Scripts\python.exe scripts\release_gate.py
.\.venv-build\Scripts\python.exe scripts\evaluate_scanner.py validation\scanner-accuracy\local-reference.json --baseline validation\scanner-accuracy\before-local-reference.json --output validation\scanner-hardening\local-reference.json
.\scripts\build_accuracy_preview.ps1
.\.venv-build\Scripts\python.exe scripts\smoke_accuracy_preview.py
.\.venv-build\Scripts\python.exe scripts\smoke_scanner_hardening.py
```
