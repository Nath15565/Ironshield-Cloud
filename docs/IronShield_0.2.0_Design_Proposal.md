# IronShield 0.2.0 Design Proposal

Status: Internal planning proposal  
Target release: 0.2.0  
Current release reviewed: 0.1.0  
Project position: Local-first defensive investigation platform

## 1. Executive Summary

IronShield 0.2.0 should be an investigation-quality release, not another scanner-rule sprint.

Version 0.1.0 already has the right defensive foundation: static file scanning, bounded archive inspection, PE analysis, signature context, startup and process review, behavior and network snapshots, triage, cases, baselines, allowlisting, quarantine, local reports, workspace storage, and a packaged Windows bundle. The largest next gain is to help users understand how those signals relate to each other over time.

The recommended 0.2.0 direction is:

- Turn scan, startup, process, network, behavior, event-log, triage, baseline, allowlist, quarantine, and case activity into a normalized local evidence ledger.
- Add an investigation timeline and correlation layer that explains why items are related.
- Upgrade the workspace schema so user decisions have history, provenance, migration, and safer persistence.
- Improve provider health, collection coverage, and report integrity so users understand what IronShield could and could not observe.
- Improve detection quality through calibration and explanation rather than simply adding signatures.
- Split the largest UI and backend modules just enough to keep future work maintainable.

This keeps IronShield clearly inside its philosophy: explainable evidence, local analysis, user review, defensive-only behavior, and offline usability.

## 2. Feature Prioritization

### Critical

1. Workspace v2 Evidence Ledger
   - Why critical: Current scan and audit outputs are snapshots, while cases and triage are durable. A normalized evidence ledger gives all future investigation features one stable local record model.
   - Risk if delayed: Timeline, correlation, report integrity, and audit history will each reinvent partial evidence structures.

2. Investigation Timeline
   - Why critical: Users need to answer "what happened first, and what changed?" across files, startup entries, processes, network endpoints, event logs, triage actions, quarantine, and case notes.
   - Risk if delayed: IronShield remains a set of useful panels rather than a coherent investigation workspace.

3. Correlation Engine
   - Why critical: A suspicious file, startup command, running process, outbound endpoint, and event-log entry may be related by path, hash, process name, PID lineage, command text, or time. IronShield should explain those relationships locally.
   - Risk if delayed: Users must manually connect evidence, which lowers defensive value for non-experts.

4. Provider Health and Collection Coverage
   - Why critical: IronShield should explicitly show what evidence sources were collected, skipped, unsupported, permission-limited, or unavailable.
   - Risk if delayed: Users may confuse "not observed" with "not present."

5. Reliability Baseline and Release Gates
   - Why critical: The next release should fix known correctness issues, expand tests around existing behavior, and protect workspace/report writes with atomic operations.
   - Risk if delayed: New workflow features will sit on fragile collection and persistence paths.

### High Priority

6. Investigation Workspace View
   - Why high: Timeline and correlation need a first-class UI surface with case-aware filtering, evidence details, and next actions.

7. Search, Filters, and Saved Review Views
   - Why high: Triage grows quickly. Users need to filter by risk, status, source, reason code, path, hash, signer, endpoint, case, and first-seen state.

8. Baseline v2 and Change History
   - Why high: Baselines exist, but 0.2.0 should turn them into explainable historical comparisons tied to runs and evidence items.

9. Case Bundle and Report v2
   - Why high: Evidence handoff is one of IronShield's strongest product claims. Reports should include manifests, schema versions, source run IDs, provider coverage, and optional redaction.

10. Detection Explainability and Calibration
    - Why high: The scanner already has many useful local signals. 0.2.0 should make those signals easier to audit, test, and tune against known-clean corpora.

11. Quarantine Integrity and Restore Preflight
    - Why high: Quarantine is the only intentional remediation action. It should have stronger integrity checks and safer restore behavior before more user workflows depend on it.

### Medium Priority

12. Local Indicator Manager
    - Why medium: Offline indicators already exist in telemetry, but users need a safe UI and schema for managing local domain/IP/file-hash indicators with source and age metadata.

13. UI Module Decomposition
    - Why medium: The single Tkinter application class is becoming large. Splitting views and services will reduce maintenance risk, but it should happen alongside feature work rather than as a standalone rewrite.

14. Accessibility and Keyboard Workflow Polish
    - Why medium: It improves daily usability but should follow the investigation workflow shape so polish lands on the right screens.

### Future Releases

- Optional cloud reputation lookups that are disabled by default and never required.
- Local rule-pack import/export, possibly including YARA-style static rules, with explicit provenance and false-positive controls.
- EVTX import mode for offline log files supplied by the user.
- Advanced query language for power users.
- Multi-workspace profiles for separating home, lab, and client investigations.
- A local extension API for read-only collectors and report renderers.

## 3. New Feature Specifications

### 3.1 Workspace v2 Evidence Ledger

Purpose: Create a durable local record of evidence items, collection runs, user decisions, links, and report exports.

User workflow: A user runs a health check or scan. IronShield stores each observation as an evidence item. Triage, cases, baselines, reports, quarantine, and allowlist decisions point back to those evidence IDs.

Technical architecture:

- Add `ironshield/evidence.py` for `EvidenceItem`, `EvidenceLink`, `CollectionRun`, and `UserAction`.
- Upgrade `WorkspaceStore` to schema `ironshield.workspace.v2`.
- Preserve v1 migration from `allowlist`, `triage`, `cases`, and `baselines`.
- Write through a temp file and replace atomically.
- Keep raw snapshots available, but make all durable workflow state reference evidence IDs.

Required backend modules:

- New: `ironshield/evidence.py`
- Update: `ironshield/workspace.py`, `ironshield/models.py`, `ironshield/reports.py`
- Tests: workspace migration, atomic save, corrupted JSON fallback, evidence ID stability

Required UI changes:

- Show "Observed in run" and "Linked evidence" in triage and cases.
- Add an evidence detail panel with source, timestamp, risk reasons, and related objects.

Potential edge cases:

- Existing `workspace.json` v1 must migrate without losing notes or statuses.
- Duplicate evidence from repeated scans should link to the latest run without erasing old observations.
- Corrupted workspace files should fail safely with a readable recovery message and backup preservation.

Implementation difficulty: High.

Expected user impact: Very high. This becomes the backbone for all future investigation features.

### 3.2 Investigation Timeline

Purpose: Present evidence and user actions in chronological order so users can understand sequence, change, and context.

User workflow: A user opens a case or global investigation view and sees a timeline: scan result, startup observation, process snapshot, network endpoint, event-log entry, triage status change, note, quarantine action, report export.

Technical architecture:

- Add `TimelineEntry` projection built from evidence items and user actions.
- Normalize timestamps to UTC in storage and display local time in the UI.
- Support filters by case, source run, evidence type, risk level, and status.
- Treat missing timestamps as "unknown time" rather than guessing.

Required backend modules:

- New: `ironshield/timeline.py`
- Update: `ironshield/workspace.py`, `ironshield/telemetry.py`, `ironshield/reports.py`
- Tests: ordering, unknown timestamps, mixed evidence types, case-scoped timeline

Required UI changes:

- Add an Investigation view with a timeline list and detail pane.
- Add "Show on timeline" actions from triage, cases, and reports.

Potential edge cases:

- Event logs may use local timestamps while scans use UTC.
- Repeated evidence may produce noise unless grouped by subject and run.
- Provider-unavailable statuses should appear as coverage context, not suspicious events.

Implementation difficulty: Medium-high.

Expected user impact: Very high. This is the clearest visible upgrade from "dashboard" to "investigation platform."

### 3.3 Correlation Engine

Purpose: Explain relationships between evidence items using transparent local rules.

User workflow: A user selects a suspicious item and sees related items with reasons such as "same SHA-256," "same executable path," "startup command launches this file," "process path matches scanned file," "event-log parent matches current process," or "endpoint first seen in this run."

Technical architecture:

- Add `ironshield/correlation.py`.
- Correlate by exact hash, normalized path, startup command target, process executable path, process name with parent-child metadata, endpoint, event subject, and close observation time.
- Store links with `source_evidence_id`, `target_evidence_id`, `relationship`, `confidence`, and `explanation`.
- Avoid opaque scoring. Correlation confidence should be simple: exact, strong, contextual, weak.

Required backend modules:

- New: `ironshield/correlation.py`
- Update: `ironshield/workspace.py`, `ironshield/audits.py`, `ironshield/telemetry.py`
- Tests: hash/path linking, command target linking, process parent linking, no-link false-positive cases

Required UI changes:

- Add "Related Evidence" panel in investigation, triage, and case details.
- Add a compact relationship visualization, initially a tree/list rather than a complex graph.

Potential edge cases:

- Same process name is weak evidence and must not be shown as a strong relationship.
- PIDs are reused, so PID links need run/time context.
- Normalizing Windows paths must preserve enough original text for reports.

Implementation difficulty: High.

Expected user impact: Very high. It makes IronShield more helpful without pretending to have malware certainty.

### 3.4 Provider Health and Collection Coverage

Purpose: Show what IronShield collected, what was unavailable, and why.

User workflow: After a health check, the user sees a coverage summary: file scan completed, startup audit completed, process paths partially restricted, event logs unavailable, network snapshot collected, baseline save succeeded.

Technical architecture:

- Add a `ProviderStatus` model with provider name, status, severity, detail, started/finished time, and remediation-neutral guidance.
- Store provider status on each `CollectionRun`.
- Use statuses in reports and case bundles.

Required backend modules:

- New: `ironshield/providers.py`
- Update: `ironshield/app.py`, `ironshield/audits.py`, `ironshield/telemetry.py`, `ironshield/scanner.py`, `ironshield/reports.py`
- Tests: unsupported platform, timeout, partial success, permission-limited process data

Required UI changes:

- Add Provider Health section to Guided Health Check and Reports.
- Use neutral wording such as "not collected" and "permission-limited" instead of suspicious wording.

Potential edge cases:

- Windows event logs may exist but contain no matching entries.
- PowerShell may be unavailable or blocked.
- Process access restrictions are normal for protected system processes.

Implementation difficulty: Medium.

Expected user impact: High. It improves trust and prevents overinterpretation.

### 3.5 Reliability Baseline and Release Gates

Purpose: Stabilize current 0.1.0 behavior before adding more workflow weight.

User workflow: The user does not see this as a feature, but experiences fewer missed entries, clearer error states, and safer workspace/report persistence.

Technical architecture:

- Fix the startup Run-key enumeration path so every registry value is evaluated, not only the final value from a key.
- Add atomic write helpers for workspace, cache, reports, quality reports, and case bundles.
- Add a small release-gate script that runs unit tests, clean-corpus validation, import/compile checks, and report generation smoke.
- Keep the release gate local and offline.

Required backend modules:

- Update: `ironshield/audits.py`, `ironshield/workspace.py`, `ironshield/cache.py`, `ironshield/reports.py`, `ironshield/quality.py`
- New: `scripts/release_gate.py` or `scripts/release_gate.ps1`
- Tests: multiple Run-key values, atomic write fallback, report smoke

Required UI changes:

- None required beyond clearer error messages when persistence fails.

Potential edge cases:

- A report target may be on a removable drive that disappears mid-write.
- Workspace recovery must not silently discard user notes.
- Tests should not depend on a live Windows registry.

Implementation difficulty: Medium.

Expected user impact: High through reliability and maintainer confidence.

### 3.6 Investigation Workspace View

Purpose: Create a primary work surface for cases, timeline, related evidence, notes, and next actions.

User workflow: A user opens "Investigations," chooses a case or all evidence, filters timeline items, reviews related evidence, updates triage status, and exports a bundle.

Technical architecture:

- Use evidence ledger, timeline, and correlation projections.
- Keep UI operations read-only unless the user explicitly updates status, notes, case membership, allowlist, quarantine, or export.
- Reuse current `WorkspaceStore` decisions after migration.

Required backend modules:

- Update: `ironshield/app.py` initially, then split into `ironshield/ui/investigations.py`
- Use: `evidence.py`, `timeline.py`, `correlation.py`, `workspace.py`

Required UI changes:

- Add sidebar item "Investigations."
- Replace scattered case/triage review flows with consistent detail panes.
- Keep existing Cases and Triage views during transition, but route deeper review into Investigations.

Potential edge cases:

- Large timelines need grouping and lazy rendering.
- Empty states must explain how to create evidence without sounding like instructions for suspicious behavior.
- Users may open old workspaces with no evidence ledger until migration runs.

Implementation difficulty: High.

Expected user impact: Very high. It makes the product feel intentional and coherent.

### 3.7 Search, Filters, and Saved Review Views

Purpose: Let users quickly find evidence and triage items across local workspace data.

User workflow: A user searches for a hash, path fragment, process name, signer, reason code, remote IP, case title, or note text. They can save filters such as "High risk, New, not allowlisted."

Technical architecture:

- Build an in-memory search index from workspace data at app startup and after saves.
- Store saved filters in workspace v2.
- Avoid external search dependencies for 0.2.0.

Required backend modules:

- New: `ironshield/search.py`
- Update: `ironshield/workspace.py`
- Tests: case-insensitive path search, hash exact search, reason-code search, saved filter persistence

Required UI changes:

- Global search box in header.
- Facets for risk, status, source, case, reason code, and observed run.
- Saved filter menu in Investigation and Triage views.

Potential edge cases:

- Very large workspaces need bounded search result counts.
- Notes may include private local paths, so search output should avoid accidental export unless chosen.
- Path normalization should not make Linux/macOS test paths fail.

Implementation difficulty: Medium.

Expected user impact: High. It reduces review fatigue as evidence volume grows.

### 3.8 Baseline v2 and Change History

Purpose: Make baselines explainable over time, not just a one-time set comparison.

User workflow: A user saves a known-good baseline, runs a later health check, reviews new/removed startup entries, process paths, endpoints, and related evidence, then marks changes as expected or needing review.

Technical architecture:

- Store baseline scope, source run ID, subject records, comparison run ID, diff records, review status, and notes.
- Link baseline changes to evidence items.
- Keep baseline changes separate from maliciousness. A change is a review prompt, not a verdict.

Required backend modules:

- Update: `ironshield/workspace.py`
- New: `ironshield/baselines.py`
- Tests: migration from v1 baselines, diff history, reviewed/ignored changes, missing provider context

Required UI changes:

- Change History view with "New," "Removed," "Reviewed," and "Expected" states.
- Baseline detail pane showing source run and comparison run.

Potential edge cases:

- Normal Windows updates can create many expected process and service changes.
- Network endpoints are noisy and should be grouped by process/domain/port where possible.
- Missing process paths should not be treated as removed processes.

Implementation difficulty: Medium-high.

Expected user impact: High. It turns a useful feature into an ongoing review workflow.

### 3.9 Case Bundle and Report v2

Purpose: Make exported evidence more trustworthy, self-describing, and easier to hand off.

User workflow: A user exports a case bundle and can include provider coverage, timeline, related evidence, triage history, notes, and optional redaction of usernames or home-directory paths.

Technical architecture:

- Use a report manifest with schema, app version, generated time, source workspace schema, source run IDs, and SHA-256 hashes of exported files.
- Include timeline and correlation data in case bundles.
- Keep suspicious binaries excluded by default.
- Add optional redaction pass for local usernames and selected path prefixes.

Required backend modules:

- Update: `ironshield/reports.py`, `ironshield/workspace.py`
- New: `ironshield/exporters.py`
- Tests: manifest hashes, HTML/Markdown escaping, redaction, no binary copying by default

Required UI changes:

- Export dialog with checkboxes for timeline, related evidence, provider coverage, and redaction.
- Report preview summary before writing files.

Potential edge cases:

- Redaction must not alter hashes or evidence IDs without saying so.
- Export paths may contain characters unsafe for filenames.
- Users may need a machine-readable JSON bundle even when redaction is enabled.

Implementation difficulty: Medium.

Expected user impact: High. It strengthens IronShield as a handoff and review tool.

### 3.10 Detection Explainability and Calibration

Purpose: Improve detection quality, false-positive control, and user trust without turning the product into a signature feed.

User workflow: A user or maintainer opens a rule catalog, sees reason codes, descriptions, score contributions, false-positive guidance, and clean-corpus coverage. Maintainers can run expanded local validation before changing rules.

Technical architecture:

- Move user-visible reason metadata into a catalog that tests can validate.
- Track reason category, score, confidence, evidence source, and false-positive guidance.
- Expand clean-corpus validation with multiple folders and a JSON summary.
- Separate "score" from "confidence" in internal metadata while keeping the UI simple.

Required backend modules:

- New: `ironshield/rules_catalog.py`
- Update: `ironshield/scanner.py`, `ironshield/static_rules.py`, `ironshield/pe.py`, `ironshield/quality.py`
- Tests: every reason has catalog metadata, clean corpus stays under threshold, malicious-like fixtures trigger expected reason codes

Required UI changes:

- Add "Why this was flagged" improvements with reason category and plain-language false-positive notes.
- Add a maintainer-facing scanner quality report view or report export.

Potential edge cases:

- Some reason details are dynamic and cannot live fully in a static catalog.
- Confidence should not be presented as certainty.
- Clean-corpus results are only as representative as the folders selected.

Implementation difficulty: Medium.

Expected user impact: Medium-high. Users get clearer explanations; maintainers get safer tuning.

### 3.11 Quarantine Integrity and Restore Preflight

Purpose: Strengthen the only intentional remediation action.

User workflow: Before restoring a quarantined file, IronShield checks whether the original path exists, whether the quarantined hash still matches metadata, whether the target directory is available, and whether the restore could overwrite anything. The user must explicitly confirm.

Technical architecture:

- Add quarantine metadata validation before restore and permanent delete.
- Store metadata hashes and current quarantined-file hash.
- Refuse unsafe restore paths unless the user chooses a new target.
- Keep permanent delete available only for files already in the vault.

Required backend modules:

- Update: `ironshield/quarantine.py`, `ironshield/app.py`
- Tests: metadata mismatch, file missing from vault, original target exists, restore to alternate path

Required UI changes:

- Restore preflight dialog with exact path, hash, and warning context.
- Quarantine detail panel showing original path, quarantined path, hash, status, and reasons.

Potential edge cases:

- Original parent directory no longer exists.
- A different file exists at the original path.
- Metadata may be present but the quarantined file was externally deleted.

Implementation difficulty: Medium.

Expected user impact: High for trust and safety.

### 3.12 Local Indicator Manager

Purpose: Let users manage local offline indicators without requiring cloud services.

User workflow: A user imports or manually adds domains, IPs, and hashes with notes, source, created date, and optional expiration. Future scans and network snapshots explain when a local indicator matched.

Technical architecture:

- Replace plain `offline-indicators.json` with schema-managed indicator records.
- Support manual add, import JSON/CSV, disable, expire, and export.
- Keep all matching local and explainable.

Required backend modules:

- New: `ironshield/indicators.py`
- Update: `ironshield/telemetry.py`, `ironshield/scanner.py`, `ironshield/workspace.py`
- Tests: import validation, domain/IP/hash matching, expired indicator ignored, malformed import rejected safely

Required UI changes:

- Indicator Manager view or tab under Allowlist/Trust.
- Indicator detail panel with source, note, age, and matched evidence.

Potential edge cases:

- Users may import overly broad domains or private IP ranges.
- Indicator source trust varies; source is context, not verdict.
- Expired indicators should remain in history but stop matching.

Implementation difficulty: Medium.

Expected user impact: Medium. It helps power users while keeping the default product offline.

## 4. Investigation Improvements

0.2.0 should make investigation flow evidence-centered:

- Add an evidence timeline that combines collection events and user decisions.
- Add related-evidence links with plain explanations.
- Store collection runs so users can compare one health check to another.
- Tie baselines to specific runs and preserve diff history.
- Preserve triage status history, not only current status.
- Add case-scoped timeline and related-evidence views.
- Show provider coverage beside every report and case bundle.
- Add evidence detail pages with source, observed time, reason codes, raw subject, normalized subject, links, and notes.
- Treat "not collected," "permission-limited," and "no matching events" as coverage context.
- Add a "review path" for each item: New -> Reviewing -> Allowed/Ignored/Quarantined/Needs Expert Review.

The best 0.2.0 mental model is that every screen should help answer one of four questions:

1. What was observed?
2. Why did IronShield consider it interesting?
3. What else is related to it?
4. What did the user decide?

## 5. Detection Improvements

Detection work should focus on evidence quality and false-positive control.

Recommended improvements:

- Create a rule catalog for every reason code, with plain-language description, score, category, expected false positives, and test fixture coverage.
- Add reason categories: file type, static content, PE structure, signature context, path context, archive safety, process relationship, network baseline, event-log signal, local indicator.
- Separate internal confidence from risk score. A high score says "review this"; confidence says how direct the evidence is.
- Expand clean-corpus validation beyond three files before adding more static rules.
- Add local indicator matching for file hashes as well as domains and IPs.
- Improve signed-file evidence by showing signer, status, and invalid reason while preserving the rule that signed does not mean safe.
- Normalize command extraction across startup entries, LNK files, scripts, and event-log messages.
- Add false-positive regression tests for common admin scripts, installers, signed vendor updaters, and ordinary Office/XML documents.
- Add detection trace output for maintainers: which modules ran, which reason codes were considered, and why a rule did or did not fire.
- Avoid increasing scores for weak signals unless paired with stronger evidence.

Detection changes to avoid in 0.2.0:

- Do not add cloud reputation as a required dependency.
- Do not add live detonation, sandbox execution, memory injection, credential access, kernel drivers, or exploit checks.
- Do not make "unsigned" a high-risk verdict by itself.
- Do not add broad signatures without clean-corpus validation.

## 6. User Experience Improvements

Recommended UX direction:

- Make Investigations the primary review surface once evidence exists.
- Keep Home focused on common safe actions and current review counts.
- Add global search in the header.
- Add facets for risk, status, source, case, reason code, signer, hash, endpoint, and first-seen state.
- Add timeline and related-evidence detail panes.
- Add provider coverage beside Guided Health Check results.
- Add clearer report/export dialogs.
- Add saved filters for repeated review workflows.
- Use neutral copy for limited coverage.
- Preserve existing simple workflows for first-time users: Run Health Check, review triage, create case, export bundle.
- Add keyboard-friendly navigation for lists, detail panes, status changes, and search.
- Keep visualization restrained: timelines, grouped lists, and relationship trees are more useful than decorative dashboards.

## 7. Architecture Review

### Current strengths

- The codebase is modular around clear defensive concerns: scanner, PE parsing, static rules, signature checks, audits, telemetry, workspace, reports, quarantine, quality, paths, and app shell.
- The scanner is bounded and static. Archive scanning has recursion, size, count, entry, and timeout limits.
- Workspace state is already separated from transient scan/report models.
- Reports escape user-controlled text.
- Quarantine is reversible and explicitly separated from scanner verdicts.
- Clean-corpus validation exists and should become a release gate.

### Bottlenecks

- `ironshield/app.py` is a large monolithic Tkinter class that owns view construction, state, workers, queue handling, workflow logic, and rendering.
- `ironshield/scanner.py` is cohesive but large. Archive handling, scoring, static content, and file orchestration could eventually split.
- `ironshield/telemetry.py` mixes provider collection, parsing, and behavior evaluation.
- `ironshield/workspace.py` is doing persistence, domain models, ingestion, baselines, allowlist, case bundle rendering, and sorting.
- JSON persistence works for 0.1.0 but needs schema migration, atomic writes, backups, and validation for 0.2.0.

### Modules to split

- Split `app.py` into view modules under `ironshield/ui/` after the Investigation view shape is clear.
- Split `workspace.py` into `workspace_store.py`, `evidence.py`, `cases.py`, `baselines.py`, and `exporters.py` only as complexity grows. Avoid a big rewrite before evidence v2 is designed.
- Split `telemetry.py` into providers, event-log parsing, behavior rules, and network normalization.
- Split report rendering from report payload construction so HTML, Markdown, JSON, and case bundles share one evidence payload.

### Modules to keep together for now

- Keep `pe.py` focused and independent.
- Keep `static_rules.py` independent from scanner orchestration.
- Keep `paths.py` small and central because writable-location behavior is release-sensitive.
- Keep `quarantine.py` isolated from scanner and workspace verdict logic.

### Scalability improvements

- Add indexes in memory for evidence by hash, normalized path, status, case, source run, endpoint, and reason code.
- Group repeated timeline entries by subject and run.
- Store large raw snapshots by run if workspace size becomes an issue.
- Avoid loading external binary evidence into case bundles by default.

### Maintainability improvements

- Add schema version constants for workspace, reports, case bundles, cache, quality reports, and indicators.
- Add migration tests.
- Add release-gate scripts.
- Add golden report fixtures for HTML/Markdown/JSON.
- Add a reason-code catalog test so user-visible detection metadata cannot drift.

### Testing improvements

- Add tests for multiple startup Run-key values.
- Add tests for workspace v1-to-v2 migration.
- Add atomic write tests with simulated failure.
- Add provider coverage tests for unsupported platform and partial failure.
- Add timeline and correlation tests that prove weak relationships are not overstated.
- Add broader clean-corpus fixtures and let maintainers point the harness at private known-good folders.

## 8. Database / Workspace Improvements

IronShield can continue using local JSON for 0.2.0 if the schema is explicit and writes are safer. SQLite is not required yet, but the schema should be designed so a future migration is straightforward.

Recommended `workspace.json` v2 top-level shape:

```json
{
  "schema": "ironshield.workspace.v2",
  "app_version": "0.2.0",
  "created_at": "2026-07-06T00:00:00+00:00",
  "updated_at": "2026-07-06T00:00:00+00:00",
  "runs": [],
  "evidence": [],
  "links": [],
  "triage": [],
  "cases": [],
  "baselines": [],
  "allowlist": [],
  "indicators": [],
  "actions": [],
  "saved_filters": []
}
```

Recommended records:

- `CollectionRun`: ID, kind, started/finished time, status, roots, summary stats, provider statuses.
- `EvidenceItem`: ID, type, source run ID, subject, normalized subject, risk score, risk level, reason codes, observed time, raw reference.
- `EvidenceLink`: source ID, target ID, relationship, confidence, explanation.
- `TriageRecord`: ID, evidence IDs, status, notes, status history, created/updated time.
- `CaseRecord`: ID, title, status, severity, notes, triage IDs, evidence IDs, timeline bookmarks, export history.
- `BaselineRecord`: ID, scope, source run ID, subject records, diff history.
- `AllowlistEntry`: kind, value, scope, note, created time, linked triage/evidence IDs.
- `IndicatorRecord`: kind, value, source, note, confidence, created time, optional expiration, enabled flag.
- `UserAction`: action type, target ID, timestamp, old value, new value, note.

Persistence recommendations:

- Write `workspace.json.tmp`, flush, then replace.
- Keep `workspace.json.bak` after successful migration.
- Validate schema on load.
- Never silently discard unknown future fields.
- Preserve old v1 files after migration until the next successful save.
- Store evidence IDs deterministically where possible for repeated observations, but preserve run-specific observation IDs.

## 9. Security Review

IronShield 0.2.0 should improve trustworthiness without making claims it cannot support.

Recommended defensive improvements:

- Atomic writes for workspace, cache, reports, bundles, indicators, and quality reports.
- Case bundle manifest with file hashes, schema version, app version, generated time, and source run IDs.
- Report validation tests for HTML and Markdown escaping.
- Workspace migration backup and corruption recovery.
- Append-only user action log inside workspace v2.
- Quarantine metadata validation before restore/delete.
- Restore preflight that refuses overwrite by default.
- Optional report redaction for usernames and selected path prefixes.
- Clear distinction between signed status, allowlist decision, local indicator match, and risk score.
- Provider coverage in every report so missing telemetry is explicit.
- Local-only indicator provenance and expiration.

Boundaries to preserve:

- Do not execute suspicious samples.
- Do not install logging providers, services, drivers, scheduled tasks, or persistence.
- Do not open credential stores.
- Do not capture packets.
- Do not auto-remediate outside explicit user quarantine/restore/delete actions.
- Do not require cloud access for any core workflow.

Important nuance: checksum-based manifests can detect accidental change or external modification after export, but they are not tamper-proof against a local attacker who can edit both content and manifest. The UI and docs should phrase them as integrity aids, not cryptographic attestation.

## 10. Two Week Development Roadmap

### Day 1: Stabilize 0.1.0 Baseline

Objectives: Fix startup Run-key enumeration coverage, add regression tests, run the full unit suite, and capture current release-gate commands.

Estimated implementation effort: 5-6 hours.

Testing requirements: Unit test for multiple values per Run key using a mocked registry adapter or extracted evaluator; full `python -m unittest discover -s tests`.

Completion criteria: Existing tests pass, new startup coverage test fails before the fix and passes after, no UI behavior regression.

### Day 2: Workspace v2 Schema Design and Migration

Objectives: Add v2 dataclasses, schema constants, load validation, v1 migration, and backup behavior.

Estimated implementation effort: 6-7 hours.

Testing requirements: v1 fixture migration, unknown-field preservation, invalid JSON recovery, backup creation.

Completion criteria: Existing workspaces load, migrated records preserve cases/triage/allowlist/baselines, tests pass.

### Day 3: Atomic Persistence Helpers

Objectives: Add shared safe-write utility and use it for workspace, cache, reports, case bundles, quality reports, and indicators where applicable.

Estimated implementation effort: 5-6 hours.

Testing requirements: Simulated write failure, replacement success, parent directory missing, report smoke.

Completion criteria: No direct high-value JSON/report writes remain without safe-write helper unless justified.

### Day 4: Collection Runs and Provider Status

Objectives: Add `CollectionRun` and `ProviderStatus`; wire scan, startup, process, behavior, network, and event-log collection to run records.

Estimated implementation effort: 6-7 hours.

Testing requirements: Run status lifecycle, unsupported provider, timeout provider, report payload includes coverage.

Completion criteria: Health check produces a stored run with provider coverage and current stats.

### Day 5: Evidence Item Ingestion

Objectives: Normalize scan findings, startup items, process items, behavior findings, network connections, and timeline events into evidence items.

Estimated implementation effort: 7-8 hours.

Testing requirements: Evidence IDs, source run links, repeated observation behavior, risk reason preservation.

Completion criteria: Existing triage ingestion uses evidence IDs while preserving current UI output.

### Day 6: Timeline Projection

Objectives: Implement timeline builder, grouping rules, case-scoped filtering, and report payload support.

Estimated implementation effort: 6-7 hours.

Testing requirements: Ordering, unknown timestamps, mixed source types, user actions in timeline.

Completion criteria: A backend timeline can be generated from a workspace without UI changes.

### Day 7: Correlation Engine

Objectives: Implement hash, path, command target, process path, parent-child, endpoint, and time-window relationship links.

Estimated implementation effort: 7-8 hours.

Testing requirements: Strong link tests, weak link labeling, PID reuse guard, no-link false-positive cases.

Completion criteria: Evidence detail API returns related evidence with explanations.

### Day 8: Investigation View Phase 1

Objectives: Add Investigation sidebar view with timeline list, selected evidence detail, provider coverage summary, and case filter.

Estimated implementation effort: 7-8 hours.

Testing requirements: `py_compile`, UI smoke where possible, empty workspace behavior.

Completion criteria: User can inspect timeline and evidence details from the desktop app.

### Day 9: Investigation View Phase 2 and Search

Objectives: Add global search, facets, saved filters, and "show related evidence" panel.

Estimated implementation effort: 7-8 hours.

Testing requirements: Search index tests, saved filter persistence, UI smoke.

Completion criteria: User can find evidence by hash/path/reason/source/status and save a review filter.

### Day 10: Baseline v2 and Change Review

Objectives: Tie baselines to source runs, store diff history, add reviewed/expected states for changes.

Estimated implementation effort: 6-7 hours.

Testing requirements: Baseline migration, diff history, missing provider status, reviewed state persistence.

Completion criteria: Change History shows run-linked additions/removals and review states.

### Day 11: Report and Case Bundle v2

Objectives: Add manifest, hashes, timeline, correlation, provider coverage, app/schema versions, and optional redaction.

Estimated implementation effort: 6-7 hours.

Testing requirements: Manifest hash verification, escaping, redaction, JSON schema checks, no suspicious binary copy.

Completion criteria: Case bundle v2 can be exported and independently checked for file consistency.

### Day 12: Detection Explainability and Calibration

Objectives: Add reason catalog, reason metadata tests, expanded clean-corpus harness options, and maintainer quality report improvements.

Estimated implementation effort: 6-7 hours.

Testing requirements: Catalog completeness, clean-corpus smoke, malicious-like fixtures, report generation.

Completion criteria: Every user-visible reason code has catalog metadata and test coverage.

### Day 13: Quarantine and Indicator Hardening

Objectives: Add quarantine restore preflight and local indicator manager backend; wire minimal UI for indicator add/import/export if time allows.

Estimated implementation effort: 6-8 hours.

Testing requirements: Quarantine integrity mismatch, missing vault file, target exists, malformed indicator import, expired indicator ignored.

Completion criteria: Restore safety checks are enforced and local indicators have schema-managed storage.

### Day 14: Release Validation, Docs, and Packaging

Objectives: Run release gate, update README and first-release follow-up docs, rebuild Windows bundle if packaging is in scope, and prepare 0.2.0 release notes.

Estimated implementation effort: 6-8 hours.

Testing requirements: Full unit suite, `py_compile`, clean corpus validation, report/bundle smoke, packaged launch smoke where available.

Completion criteria: Release candidate has passing tests, updated docs, generated quality report, and known limitations captured.

## 11. Stretch Goals

These are good 0.3.0 or later candidates:

- EVTX import wizard for user-supplied Windows event logs.
- Optional offline YARA/static rule pack support with provenance and clean-corpus gates.
- Advanced evidence graph visualization after list/tree correlation proves useful.
- Workspace profiles for separating personal, lab, and client investigations.
- Local-only automation reminders that prompt the user to run checks without installing services or scheduled tasks.
- Optional cloud reputation lookups behind explicit opt-in, with all results marked as external context.
- Report template customization for home users, IT helpers, and professional handoff.
- A read-only collector extension API with strict safety rules and no persistence creation.

## Recommended 0.2.0 Release Definition

The tightest useful release is:

- Workspace v2 evidence ledger
- Collection runs and provider coverage
- Investigation timeline
- Correlation engine
- Investigation view with search/filter
- Baseline v2 change history
- Case bundle/report v2 with manifest
- Reliability fixes and release gates

That package delivers a major product leap while staying faithful to IronShield's purpose: local, defensive, explainable investigation.
