# IronShield changelog

## Evidence identity preview — 2026-09-22

- Preserve separate file-copy and socket observations; distinguish equal content from shared paths.
- Normalize event subject processes separately from log-writer PIDs and collect process creation times for safer parent attribution.
- Deduplicate fully identified Windows events across collections while preserving run membership, review notes and case references; keep incomplete events separate across runs.
- Replace basename/subject/name joins with exact path references and process-instance links; index candidates and rebuild legacy relationships on the next correlation pass.
- Pass 563 tests and the configured release gate; build separately under `dist/evidence-identity`. See `docs/Evidence_Identity_2026-09-22.md`.

## Scan performance preview — 2026-09-22

- Inspect larger selections with up to four workers by default, bounded in-flight work, separate worker state, deterministic published ordering and shared cancellation/deadline checks. CLI supports `scan --workers 1` through `8`.
- Checkpoint the cache after 50 accepted records or two seconds between results, and flush accepted records when finishing or cancelling. Preserve content, policy, origin and stable-file validation.
- Persist scan, startup, process, behavior, watcher and USN collection results on a serial background worker; publish changes with conflict-aware review preservation. Combine process/behavior ingestion into one save.
- Recompare relationships involving ingested evidence instead of rebuilding every historical pair. Reuse existing unaffected links.
- Coalesce scan progress and populate large file/archive result trees in small batches. Deduplicate overlapping selected paths while retaining distinct hard-link path context.
- Build separately under `dist/scan-performance`; see `docs/Scan_Performance_2026-09-22.md`.

## Responsive interface preview — 2026-09-22

- Move posture workspace projection, persistence and history validation off the Tk interface thread; retain corruption checks and authoritative posture snapshots on projection failure.
- Recompare evidence pairs involving the refreshed posture run instead of rebuilding every historical pair. Preserve unaffected relationship records.
- Publish only saved additions to the live workspace, preserving review edits and advancing their merge baseline. Fix an aliased initial saved-filter baseline exposed by the concurrency regression.
- Bound queue processing between input events, coalesce history refreshes, and reuse section tab buttons.
- Separate preview: `dist/responsive-ui/IronShield/IronShield.exe`; see `docs/Responsive_UI_2026-09-22.md`.

## Dark interface preview — 2026-09-22

- Implement the accepted charcoal/cyan visual direction with a focused Overview, segmented evidence-backed gauge, key Windows indicators, scan choices, attention items and activity.
- Retain all detailed workflows and health evidence; apply the shared palette to posture pages, tables, inputs and Windows Companion.
- Add fresh Windows-check refresh, activity-only scan animation, and clearer scan-result space/scrolling. No sample scores ship in the app.
- Build separately under `dist/dark-ui`; see `docs/Dark_UI_2026-09-22.md`.

## Windows Companion — 2026-09-22

- Add a Windows-backed activity and inventory panel from Dashboard and Scan → Files, with saved snapshots, conservative configuration comparisons, and sanitized exports.
- Expose Defender scan/update controls with managed-policy enforcement, explicit offline restart confirmation, and clear command/scan-result separation.
- Read Defender lifecycle events, active firewall rules and filters, scheduled tasks, and Windows services without executing discovered content.
- Verify current-boot LSA protection from structured WinInit evidence; preserve Unknown when proof is missing.
- See `docs/Windows_Companion_2026-09-22.md`. VirusTotal remains deferred.

## Secure Boot and LSA reporting correction — 2026-09-20

- Reject posture query errors even alongside zero exit codes and valid JSON; prevent missing Secure Boot output from becoming false.
- Use a strictly validated, attributed Windows boot-state registry fallback when firmware querying is permission-limited.
- Stop inferring current LSA runtime protection from registry preferences. Preserve configuration separately and avoid unsupported health penalties.
- See `docs/Posture_Correction_2026-09-20.md`; the corrected preview is built separately so an open older executable is preserved.

## Reliability and evidence integrity — 2026-09-20

- Fix stale-file quarantine/cache decisions, interruption recovery, vault path confinement, report-over-input writes, concurrent workspace updates, and corrupt-history preservation.
- Make incomplete scans and failed providers explicit; apply managed scan/watch boundaries and deadlines consistently; redact shareable exports; prevent overlapping watcher workers and abandoned combined-check locks.
- 500 tests pass, including 29 new reliability regressions; the release gate and both packaged scanner/Defender entry-point checks pass.
- Preserve Windows named streams during quarantine and restore. See `docs/Reliability_2026-09-20.md` for recovery, validation, and limits. VirusTotal remains deferred.

## Defender follow-up and Review — 2026-09-20

- Add saved-result refresh and `refresh-check`: read delayed detection/action evidence without requesting another scan. Preserve original reports and each revision; keep unconfirmed scan completion and unavailable evidence explicit.
- Connect attributed scanner indicators and Defender detections to Review, with stable rows, report links, preserved notes, and follow-up for newly outstanding actions.
- Query effective path exclusions through the supported Defender interface when accessible; otherwise show **Coverage not verified**. Keep protection state and inspection limits separate.
- See `docs/Defender_Followup_2026-09-20.md` for usage, evidence, and remaining limits.
- 471 tests pass, including 29 follow-up tests. Both packaged entry points pass harmless live checks, refresh and audit-policy checks; the ten-fixture scanner package comparison still passes. Live real-time protection is On; this unelevated session cannot verify exclusions.

## Defender combined file check — 2026-09-20

- Add **Check File with Defender** in Scan → Files and `check-file` in the CLI: uncached static analysis and a requested Defender custom scan, with separate evidence and a shared result.
- Correlate exact-path, timestamped detection changes against earlier history; distinguish old records, incomplete checks, changed files, and reported Defender actions. Retain normal Defender remediation and show background protection state.
- Add saved/reopenable JSON reports, target validation, policy gates, cooperative cancellation, and no duplicate automatic quarantine. Keep static-only scans available.
- See `docs/Defender_Joint_Check_2026-09-20.md` for boundaries and verification.
- 442 tests and the release gate pass. Both packaged entry points completed a harmless live Defender scan, respected audit policy, and retained source parity in the existing ten-fixture scanner smoke. Real threat/remediation cases were simulated.

## Literal script analysis preview — 2026-09-16

- Connect bounded literal PowerShell download/output paths to later invocation and resolve simple batch command variables, with conservative scope and expansion boundaries.
- Require utility command position; distinguish training prose, comments, and literal strings from direct command evidence. Retain direct utility, wrapper, continuation, and decoded-command checks.
- Report text-decoding, syntax, and analysis-budget gaps as zero-point partial inspections; cache version 11.
- 401 tests pass. Locked development results improve from 10/12 to 12/12 inert patterns and 1/22 to 0/22 benign warnings. Reserved results remain 7/8 patterns and 0/8 benign warnings. All 97 cases have no new regressions; local results remain one warning and seven partial inspections. See `docs/Script_Analysis_2026-09-16.md`.

## Repeatable evaluation lab — 2026-09-16

- Freeze the current scanner source, preview package, and recorded evidence with a 1,239-file integrity manifest.
- Add locked suites: 40 development fixtures, 20 reserved fixtures, 12 hash-pinned Windows references, and 25 local observation files. Observation files are excluded from accuracy calculations.
- Record missed patterns, missing expected evidence, benign warnings, inspection coverage, errors, scan time, and complete scan configurations. Reject changed inputs, settings, threshold, membership, origin tokens, signature outcomes, or baseline records during comparison.
- Add a development-only regression gate; keep reserved/local suites behind explicit flags. Preserve known baseline misses without calling them newly introduced regressions.
- 362 unit tests pass. The expanded baseline exposes one benign-fixture warning and three inert-pattern misses. Scanner detection/scoring code and the preview package are unchanged in this pass.

## Roblox context preview — 2026-09-16

- Recognize bounded version-0 Roblox binary chunk framing and expected compression; retain strong evidence, raw entropy observations, and filename/content mismatch warnings.
- Explicitly report that Roblox model properties and embedded scripts are not decoded or semantically inspected, including for renamed recognized models.
- Clarify that Internet-zone metadata describes a copy's recorded transfer context, not its creator or original creation location. Preserve the metadata and its score.
- Cache version 10; 347 tests pass. Same 25-file source replay: warnings 3 to 1, partial inspections 3 to 7 as the four model coverage gaps become explicit. Clumps remains at 38. See `docs/Roblox_Context_2026-09-16.md`.

## Office relationship preview — 2026-09-16

- Parse each Office relationship separately instead of treating every external link as external content and mixing it with unrelated internal targets.
- Keep ordinary HTTP/HTTPS/mailto hyperlinks as zero-point context; retain review warnings for templates, external content, unknown relationship types, and unusual hyperlink targets.
- Bound relationship reads and record malformed, rejected, oversized, or uninspected XML as coverage gaps. Reject DTD/entity declarations without resolving files or URLs.
- Bump scan cache to version 9. All 337 tests pass; the same 25-file source replay falls from 4 to 3 warnings with 3 partial inspections preserved. See `docs/Office_Relationships_2026-09-16.md`.

## Scanner context preview — 2026-09-16

- Restore the existing verified-installer score cap for routine PE capability imports; stronger evidence still prevents the cap.
- Recognize bounded PNG, JFIF JPEG, and ZIP headers to remove generic entropy points caused by expected compression, retaining raw evidence and all other rules.
- Inspect recognized ZIP containers under other extensions, including Office documents; preserve strong format-mismatch, macro, and child findings.
- Give archive coverage gaps zero risk points while preserving incomplete-inspection verdicts; aggregate adjusted child scores. Invalidate older scan results with cache version 8.
- 322 tests pass. The same 25 hash-matched ordinary-use files produce 4 review warnings, down from 14, with all 3 partial inspections retained. See `docs/Scanner_Context_2026-09-16.md` for scope and remaining warnings; this is not a measured malware-detection rate.

## Scanner hardening preview — 2026-09-16

- Bind cached findings to the full scanner configuration; invalidate pre-fix cache entries with version 7.
- Cap archive input at 64 MiB by default before container inspection; bound reads even if files grow, and check cancellation/time between chunks.
- Iterate TAR members lazily and retain ZIP findings when another entry cannot be read.
- Require connected command-text evidence and utility-specific arguments for command-chain warnings.
- 304 tests pass; all eight suspicious-pattern fixtures retained and local-reference false alarms reduced from 2/12 to 0/12. See the hardening report for scope and limitations.

## Scanner accuracy preview — 2026-09-16

- Deduplicate overlapping extension evidence, reduce generic PE import capability weight, and retain injection/credential-access warnings.
- Repair Authenticode invocation and signature memo freshness; expose unreadable/partial inspection in desktop, JSON, and reports.
- Preserve nested archive coverage gaps and recognize unsupported 7z/RAR candidates.
- Add labelled before/after evaluation and release regression gates; fail incomplete/empty clean-corpus validation.
- See `docs/Scanner_Accuracy_2026-09-16.md` for measurements and unresolved false positives. No real-world RAT detection rate is claimed.

## 0.4.0 production hardening milestone - 2026-07-31

- Endpoint UI: removed package-signing badges, checking text, and unsigned-package alert state from the desktop health banner while retaining CLI, support-bundle, build, release-gate, and deployment signature validation.
- Home: added a compact **Today's answer** summary that states whether current evidence supports a broadly-okay conclusion, surfaces the top prioritized item with observation time and rationale, names a safe next step, and counts stale, missing, permission-limited, or otherwise incomplete evidence without adding persistence or remediation.
- Dashboard: added actionable coverage gaps to **Needs attention**, ordered after safety caps and scored deductions; expanded Monitoring Coverage with weighted and known/applicable counts; added resize-safe trend rendering, score-gap handling, and a confidence-only state when no score is available.
- Activity: unified recent protection activity across health assessments, workspace actions, posture changes, Defender protection-control events, and completed eligible broad scans while excluding watcher and single-file runs from broad-scan activity.
- Scoring: connected existing Controlled Folder Access, BitLocker/device encryption, Windows Update, pending restart, Defender intelligence/scan age, and UAC collector states to regression-proven health contributions; preserved explicit timeout, malformed, unavailable, and cancelled states as confidence-lowering coverage gaps.
- Evidence reconciliation: refreshes health after startup, process, behavior/Defender-event, and watcher evidence; suspicious watcher findings now enter triage and can affect threat activity without resetting broad-scan freshness.
- Assessment identity: includes unresolved-evidence observation time and Defender-event state in source hashing so newly observed evidence is persisted while unchanged assessments remain deduplicated.
- Consistency: health reconciliation now scores a detached workspace snapshot that preserves triage display overlays, preventing concurrent UI/workspace changes from producing mixed assessments.
- Tests: added regression coverage for collector-to-score integration, failure-state confidence, source hashes, coverage-gap ordering/details, confidence-only trends, recent activity projection, detached snapshots, event-review triage overlays, and watcher threat/freshness behavior.
- Documentation: clarified coverage-gap prioritization, monitoring counts, automatic evidence reconciliation, watcher boundaries, recent activity sources, and confidence-only trend behavior.
