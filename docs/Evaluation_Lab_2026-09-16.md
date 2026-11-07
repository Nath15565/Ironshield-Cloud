# Repeatable evaluation lab — 16 September 2026

This pass freezes the current scanner and creates a larger evaluation baseline. It changes evaluation tooling, tests, and documentation; it does not change detection rules, scores, or the packaged application's behavior. The preserved package is the previously verified Roblox-context preview.

## Frozen baseline

`baselines/scanner-2026-09-16-v1` contains the runnable preview package, source, tests, scripts, documentation, and selected historical validation evidence. `snapshot-manifest.json` records sizes and SHA-256 values for 1,239 files (46,200,621 bytes). The evaluation runner verifies that file membership and contents still match. The package's own release manifest also validates. The source snapshot records the preceding 347-test baseline; the evaluation-tool changes bring the working tree to 362 passing tests.

`baselines/evaluation-suite-v1` contains the initial per-case evaluation reports and a lock linking their hashes, the suite lock, and the frozen scanner manifest. Baseline capture refuses to overwrite an existing baseline. These are hash-verified local baselines, not signed or tamper-proof archives. New output directories also refuse overwrites.

## What is evaluated

| Set | Cases | Profile | Purpose |
| --- | ---: | --- | --- |
| Development | 40 | Controlled | 22 authored benign cases, 12 inert suspicious-pattern cases, 6 deliberate inspection gaps |
| Reserved | 20 | Controlled | 8 benign cases, 8 inert patterns, 4 inspection gaps; planned release checks only |
| Local reference | 12 | Controlled | Exact Windows utilities previously observed with valid Microsoft signatures, pinned by SHA-256 |
| Local observations | 25 | Default, cache disabled | Existing installers, Minecraft mod/archive, documents, scripts, images, and Roblox assets; security ground truth unknown |

All four sets total **97 cases**. No fixture or sampled file is executed, imported into an application, extracted to disk, or quarantined. Synthetic content lives in JSON and is constructed in memory. Inert commands use reserved example domains. Shortcut and macro examples are marker fixtures, not functional malware. The synthetic JAR is packaging-only; real Clumps and signed installers occur in the local observations set.

The controlled profile disables signature checking and suspicious-path scoring; the default profile retains both. Both disable scan-cache reuse and provide no known-clean hash exemptions. Per-case archive/prefix limits are explicit. The reports record the entire effective configuration and its hash, file identity, profile, reason codes, expected evidence, inspection status, and timing.

The local references are a documented benign assumption, not independent malware ground truth. Local observation files have no asserted security labels: warnings there do not become false-positive counts. The 25-file replay remains 1 warning and 7 partial inspections. Exact local paths are used without folder recursion; the DNO folder is outside every manifest. Local files must still exist with the pinned hashes, or evaluation stops rather than silently substituting a new file.

## First recorded result

| Set | Benign warnings | Inert patterns detected | Pattern misses | Partial/unreadable | Errors | Scanner-call time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 1 / 22 | 10 / 12 | 2 | 7 | 0 | 0.009 s |
| Reserved | 0 / 8 | 7 / 8 | 1 | 4 | 0 | 0.004 s |
| Windows references | 0 / 12 | N/A | N/A | 0 | 0 | 0.441 s |
| Local observations | Not labelled | N/A | N/A | 7 | 0 | 9.387 s |

Development coverage includes the six expected gaps plus a traversal-path warning whose inspection limitation is explicitly reported. The `pattern_evidence_missed` metric additionally catches cases that cross the score threshold but omit an expected reason; in this baseline it agrees with the three threshold misses.

The concrete development findings are:

- `literal-example`: a quoted command in benign training prose scores 30. The scanner recognizes the command but does not understand that it is being discussed.
- `ps-two-step`: a download followed by invocation on another PowerShell line scores 18 and lacks the expected script-behavior reason.
- `cmd-variable`: a batch file assigns a utility name to a variable and invokes that variable on the next line; it scores 18 and lacks the expected launch-chain reason.

The reserved baseline contains one additional missed inert pattern. Its detailed result is stored for traceability, but should not be used as a development target while continuing to describe the set as reserved.

These failures are intentionally retained. The scanner was not tuned during suite creation, and no expectations were relaxed to make the baseline green. Regression success means "no new deterioration versus this baseline," not "all patterns detected." The next detector work should use the two development command-flow misses with matched benign controls, and check the quoted-training false alarm alongside them.

## Reserved-set discipline

Membership and content were authored and locked before the first runs. Development and reserved fixtures share no exact content hashes or declared families. The reserved set was run once to capture this baseline. It is therefore **reserved from tuning**, not unseen, blind, or independently authored. It remains a synthetic regression exercise, not a malware benchmark.

Use development cases while changing the scanner. Run reserved cases only after a candidate is complete. If reserved results are used to guide a fix, graduate those cases to development in a new suite version and author a fresh reserved set. Do not modify the existing locked manifests or silently replace baselines. Old legacy accuracy fixtures still run in the pre-existing gate; their historically named `holdout` cases are separate from this new reserved set.

## Commands

Run the normal development gate (no reserved or local-file scan):

```powershell
.\.venv-build\Scripts\python.exe -B scripts\release_gate.py
```

Run just the new development suite:

```powershell
.\.venv-build\Scripts\python.exe -B scripts\run_evaluation_suite.py
```

At a planned release check, explicitly include reserved and hash-pinned local inputs:

```powershell
.\.venv-build\Scripts\python.exe -B scripts\run_evaluation_suite.py --include-reserved --include-local
```

Reports go into timestamped `validation/evaluation-v1/runs` directories. `--output` can select a new output directory. `--include-local` is machine-specific; the default synthetic gate needs no original Downloads files. Every run still needs the frozen baseline files.

Initial setup was performed with `scripts/create_evaluation_suite.py`, followed by `scripts/run_evaluation_suite.py --include-reserved --include-local --record-baseline --output validation/evaluation-v1/initial-run`. Both creation steps refuse to overwrite their existing artifacts. They are not routine test commands.

## Comparison rules and verification

The runner rejects changed manifest hashes, case membership, content hashes, threshold, scanner configuration, origin stream stat tokens, or recorded signature outcomes before treating two results as comparable. File hashes are rechecked against scanner results, and links/reparse points are refused for file inputs. Origin tokens use stream size and modification time; they are not a forensic proof of unchanged provenance. A Windows update or trust change may require an explicitly reviewed new baseline.

New benign warnings, lost detections, lost expected evidence, read failures, and inspection-coverage changes fail the regression gate. A vanished coverage gap requires review even if it might reflect a real improvement. Known baseline misses remain visible without permanently failing the gate. Scores and reasons stay in the per-case reports; totals do not replace them. Timing is reported per case and group without a flaky speed threshold. Single-run times are descriptive, exclude fixture creation/preflight hashing, and are not throughput benchmarks.

Verification: **362 unit tests pass**, including 15 new evaluation-tool regressions; the full release gate passes, including its new development-suite step. The new tests cover label separation, timing/config capture, bad provenance, changed hashes, link rejection, incomparable baselines, known misses, new false alarms, lost evidence, coverage changes, snapshot drift, locked membership, and reserved-set exclusion from the normal gate. Frozen-package integrity validates. Only `ironshield/evaluation.py` changed among package modules; detection/scoring modules match the frozen source. No package rebuild was needed for this tooling-only pass.

Initial measurements and case details: `validation/evaluation-v1/initial-run/summary.md` and its four JSON reports. Full verification log: `validation/evaluation-v1/release-gate.txt`.

A second run of development plus both local sets reproduced the classification results with no new regressions or scan errors. It exercised comparisons against the captured reports for controlled fixtures, Windows references, and the default-profile local files. The reserved set was not rerun. Results are in `validation/evaluation-v1/verification-run/summary.md`; timings varied slightly as expected.

There are no verified malicious samples in this suite. Malware recall remains null. Neither passing unit tests nor detecting inert patterns establishes a real-world RAT detection rate.
