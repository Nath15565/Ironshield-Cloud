# Literal script analysis — 16 September 2026

IronShield now connects a narrow set of literal script operations across commands. The two development misses are detected, and the quoted training example no longer produces a launch-chain warning. The existing thresholds and reason scores are unchanged. Cache version 11 invalidates results from older detector versions.

## Measured change

The locked evaluation manifests and frozen baselines were preserved. Development cases guided implementation; the reserved cases were run only after the detector candidate and its regression tests were complete. No scanner changes were made in response to reserved results.

| Measure | Frozen baseline | This candidate |
| --- | ---: | ---: |
| Development inert patterns detected | 10 / 12 | 12 / 12 |
| Development benign fixtures warned | 1 / 22 | 0 / 22 |
| Reserved inert patterns detected | 7 / 8 | 7 / 8 |
| Reserved benign fixtures warned | 0 / 8 | 0 / 8 |
| Windows reference warnings | 0 / 12 | 0 / 12 |
| Local observation warnings | 1 / 25 | 1 / 25 |
| Local observation partial inspections | 7 / 25 | 7 / 25 |
| Scan errors across the 97 cases | 0 | 0 |

The PowerShell two-step fixture rises from 18 to 42; the indirect batch command rises from 18 to 48. Training prose falls from 30 to 0. No new regression was recorded in detection, expected evidence, coverage, signatures, or input identity. The runner verified all 1,239 frozen snapshot files and the locked baseline reports.

One reserved PowerShell alias pattern remains below the review threshold. That is a recorded limitation, not a passing detection. Any future work using it as a development target should graduate it into a new development suite and create fresh reserved cases. The reserved set is reserved from tuning, not blind or independently authored.

These are authored inert pattern fixtures and local observations, not verified malware samples. The 25 local files have no asserted security ground truth; their warnings are not counted as false positives. Pattern success does not establish a RAT detection rate.

## What changed

- For `.ps1` and `.psm1`, a literal HTTP(S) `Invoke-WebRequest` output can be connected to a later invocation of the same path using `&`, dot invocation, a relative command path, or `Start-Process`. Matching normalizes Windows path separators and case without reading the target. Only the full `Invoke-WebRequest` name and the small documented argument subset are supported.
- For `.cmd` and `.bat`, simple literal `set` assignments can resolve a later `%variable%` command. Reassignments, complex assignments, scope changes, and control-flow barriers discard tracked values. Compound lines and parenthesized blocks do not receive variable-flow inference because their expansion timing differs. Host environment variables are never consulted.
- Utility warnings now require command position with connected arguments. Full executable paths, explicit call operators, and bounded `cmd /c` or PowerShell `-Command` wrappers remain recognizable. Quoted training prose and echoed utility names no longer qualify merely because a utility name occurs inside them.
- Script comments, quoted literal assignments, multiline strings, and here-strings receive basic lexical handling. Script analysis never executes input, imports it, resolves its URLs, or launches downloaded paths.
- Size, command, variable-count, decoding, and unterminated-string/comment limits produce a zero-point `script_analysis_limit` reason and partial inspection, including when nested in archives.

The PowerShell download subset accepts a positional URI or `-Uri`, one `-OutFile`, and optional `-UseBasicParsing`; other parameter forms do not get download-flow inference. Unknown intervening commands invalidate tracked downloads. This intentionally small subset does not resolve aliases, arbitrary variables, expressions, functions, pipelines, branching, working directories, or dynamically constructed paths. Existing heuristic marker rules still apply where appropriate. VBS, JavaScript, HTA, embedded binary strings, and Roblox script decoding did not gain a full parser in this pass.

Bounds: 256 Ki characters, 4,096 statement units, 8,192 characters per unit, 128 batch variables, and a maximum 32-unit download-to-invocation distance. UTF-8 (with optional BOM) and BOM-marked UTF-16 are accepted. Unrecognized encodings are reported as incomplete. A completed bounded scan still does not mean every language feature was interpreted or that a file is safe.

## Verification and artifacts

The release gate passes with **401 unit tests**, including 39 new script-analysis regressions. Matched controls cover download-only scripts, unrelated or reversed launches, path changes, overwritten variables, unknown environment values, batch expansion timing, comments and literals, decoding and size limits, and preservation of direct utility warnings. Existing scanner and legacy fixture gates continue to pass.

Source results: `validation/script-analysis/release-evaluation/summary.md` and the four adjacent JSON reports. Full gate output: `validation/script-analysis/release-gate.txt`. Pre-edit working source: `validation/script-analysis/source-before.zip`. The original frozen source/package remain in `baselines/scanner-2026-09-16-v1`.

The unsigned preview was rebuilt at `dist/scanner-accuracy/IronShield/IronShield.exe`, with `IronShieldCLI.exe` alongside it. Both packaged entry points match source on ten inert inputs, including nested script findings and inspection gaps, checked by `scripts/smoke_script_analysis.py`. Evidence is recorded in `validation/script-analysis/package-smoke.json`. The existing packaged scan/signature and source-widget smoke also passes; this verifies the inspection-limit row and details, not visual layout. No fixture commands are executed.

The same 25 hash-matched Downloads files were replayed through source and the packaged CLI. All scores, reasons, adjustments, signatures, errors, coverage limits, and nested findings match (`validation/script-analysis/replay-parity.txt`). Both scans retain one warning, seven partial inspections, and zero errors. Source and packaged single-run wall times were 10.145 s and 27.932 s respectively; the packaged replay includes 25 separate process launches, so this is not a throughput comparison. Release manifests were regenerated and package integrity validated after the final report was included.

## Semantics references

The narrow recognizer follows documented [Invoke-WebRequest output parameters](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest?view=powershell-7.6), [PowerShell call-operator behavior](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_operators?view=powershell-7.4), and [Windows set variable syntax](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/set_1). It is not an implementation of the complete languages.
