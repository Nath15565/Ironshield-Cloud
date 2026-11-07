# Security Posture Monitoring - Implementation Plan

Status: implemented and release-verified for IronShield 0.3.0

## 1. Purpose and safety boundary

Security Posture Monitoring is a read-only IronShield subsystem that records the state of Windows security protections, detects drift between immutable snapshots, and preserves each observed change in a tamper-evident append-only audit ledger.

It is not an antivirus engine and it does not remediate settings. The subsystem will never write registry values, change policy, enable or disable Windows features, install a service or scheduled task, or execute collected content. PowerShell is limited to fixed, source-controlled read commands for supported Windows cmdlets and CIM providers.

"Continuous" monitoring in the first release means an initial collection, native `RegNotifyChangeKeyValue` signals for fixed security-policy registry scopes, and low-frequency reconciliation for CIM, firmware, WMI, missed, and offline changes while the IronShield desktop application is open. Native signals are debounced before collection. The subsystem does not create persistence to run itself in the background. Boot identifiers and provider-coverage records make monitoring gaps explicit.

## 2. Existing-product architecture decision

The pre-change IronShield 0.2.1 baseline was a Python 3.11 application with a Tkinter desktop shell, a standard-library backend, a PyInstaller Windows bundle, and a Python-native evidence/workspace lifecycle. A single WPF subsystem could not be embedded in that shell. It would introduce a second runtime, navigation system, persistence owner, lifecycle, test lane, and package handoff.

The first release therefore implements the requested modern Windows security UI inside IronShield's existing desktop shell. A literal WPF implementation should be handled only as a future whole-shell migration over the stable posture service and serialization contracts delivered here. This preserves one application, one local data root, one evidence timeline, and the existing `dist\IronShield` delivery shape.

## 3. First-release coverage

The monitor registry will contain independent collectors for:

- Microsoft Defender protection state: real-time protection, cloud protection, behavior monitoring, Tamper Protection when exposed, and scan-history summary.
- Microsoft Defender exclusions: paths, extensions, and processes.
- Device security: Memory Integrity (HVCI), Local Security Authority protection, Virtualization Based Security, Secure Boot, and the Microsoft vulnerable-driver blocklist.
- Windows Firewall: Domain, Private, and Public profiles.
- Windows Exploit Protection system configuration.
- Windows SmartScreen.
- Fast Startup.
- Installed antivirus providers reported by Windows Security Center.

Unavailable, unsupported, permission-limited, timed-out, malformed, and missing values remain explicit. They are never converted to `Disabled`.

## 4. Module layout and dependency direction

```text
ironshield/posture/
    __init__.py          public API and schema constants
    canonical.py         deterministic JSON and deep-freeze helpers
    models.py            immutable snapshots, settings, changes, audit records
    contracts.py         monitor/data-source protocols and collection context
    windows_sources.py   fixed read-only PowerShell and registry adapters
    monitors.py          independently registered first-release monitors
    notifications.py     native read-only registry change signals
    mitigations.py       schema-aware Exploit Protection interpretation
    comparison.py        added/removed/modified/unknown/set-member drift
    severity.py          direction-aware severity and recommendations
    scoring.py           explainable posture score plus coverage
    storage.py           immutable snapshots, object deduplication, audit chain
    service.py           orchestration, cancellation, scheduling, correlation
    integration.py       batch projection to WorkspaceStore evidence/triage
    presentation.py      toolkit-independent filtering and UI labels
```

Dependency direction is models/contracts -> collectors and engines -> storage/service -> workspace/UI integration. Monitors depend only on the source protocol and collection context. The service receives a sequence of monitors through constructor injection, so a future monitor can be registered without editing existing monitor implementations.

## 5. Immutable snapshot contract

Each `PostureSnapshot` contains:

- Schema and stable snapshot identifier.
- UTC collection timestamp.
- Machine name, architecture, Windows edition/version/build, and a hashed machine identifier.
- Boot identifier derived from the observed boot time and machine context.
- A deterministic tuple of immutable `PostureSetting` records.
- Provider coverage/status records.
- Overall score, score deductions, known/applicable weight, and coverage percentage.

Nested setting values are stored as canonical JSON text plus a SHA-256 hash. Callers receive newly parsed values, so a frozen snapshot cannot be mutated through a retained list or dictionary reference.

Large configuration values, such as Exploit Protection state and antivirus-provider lists, are stored once in a content-addressed object directory and referenced by hash from snapshot files. Snapshot IDs are hashes of canonical snapshot content.

## 6. Collection and read-only enforcement

`PostureDataSource` exposes named, allowlisted read operations rather than accepting arbitrary PowerShell text. The Windows adapter maps those operation names to fixed scripts. Source tests reject write-capable verbs and registry access modes.

Registry reads use `winreg.OpenKey` with read-only access and never create a key. PowerShell launches use `-NoProfile -NonInteractive` with bounded timeouts and capture JSON only. No setting value, path, or other user-controlled string is interpolated into a script.

Collectors run independently behind a serialized orchestration boundary that avoids overlapping native reads. One failure produces an explicit provider result and per-control `Unavailable` settings for that monitor without discarding successful observations from peers. Monitor-owned setting definitions make these coverage gaps extensible. Cancellation persists any produced snapshot as explicitly partial/cancelled and creates placeholders for skipped controls; it is never committed as complete.

## 7. Comparison, severity, scoring, and correlation

Comparison supports any two stored snapshot IDs and produces stable change IDs for:

- Added setting.
- Removed setting.
- Modified value.
- Collection state becoming unknown/unavailable or becoming known again.
- Defender exclusion member added or removed.
- Large configuration hash changed.

`PostureSeverity` is separate from `ChangeDirection`. Severity is Informational, Low, Medium, High, or Critical. Direction is Degradation, Improvement, Neutral, or Coverage. The UI presents an improvement as `Positive Improvement` without treating it as a sixth risk severity.

Required rules include:

- Secure Boot enabled to disabled: Critical degradation.
- Firewall, runtime-confirmed Memory Integrity/VBS, configured LSA protection, Defender protection, SmartScreen, an unambiguous positive-semantics Exploit Protection mitigation, or the vulnerable-driver blocklist enabled to disabled/weakened: High degradation.
- Defender exclusion added: High degradation.
- Protection disabled to enabled, or exclusion removed: improvement.
- Fast Startup disabled: Informational neutral change.
- Known to unknown/unavailable: coverage change, never a protection-loss verdict.

The score uses only known and applicable control health, while the coverage denominator retains every expected first-release control unless Windows explicitly reports it not applicable. Missing or unknown data therefore lowers coverage and cannot produce a reassuring fully observed presentation. Registry configuration alone is not healthy-runtime proof for HVCI, LSA protection, or VBS. Exploit Protection is monitored, hashed, compared, and severity-classified but is excluded from the aggregate score until a complete version-specific mitigation policy can interpret inverse and default semantics safely. Each score deduction names the affected setting and weight.

Changes from one comparison are correlated by component/family, boot identifier, and collection window. Matching Microsoft Defender Operational event 5007 evidence can be linked contextually when normalized setting identity and time window agree; correlation never claims process or user attribution that was not collected.

## 8. Forensic persistence

The authoritative store lives under `app_data_dir()/posture`:

```text
posture/
    .posture.lock
    .pending-commit.json
    objects/<prefix>/<sha256>.json
    values/<prefix>/<sha256>.json
    snapshots.jsonl
    snapshot-checkpoint.json
    audit.jsonl
    audit-checkpoint.json
    audit-tail-fragments/<sha256>.part
```

Snapshot and large-value objects are content addressed and published from same-directory, fully flushed temporary files. Existing correct content is reused; a short or corrupt legacy object is preserved before atomic repair. Snapshot index and audit records append complete, single-line canonical JSON under a shared thread lock plus a bounded cross-process lock, flush, and `fsync` before success is reported. A durable pending-commit journal idempotently completes an interrupted snapshot-plus-audit transaction.

Every audit entry includes UTC timestamp, unique identifier, sequence number, snapshot-before and snapshot-after IDs, component, setting, old and new value summaries, detection source, severity, direction, explanation, recommended action, correlation identifier, previous-entry hash, and entry hash.

Startup validation checks snapshot identity/object binding, index sequence/checkpoint, audit sequence, and the SHA-256 chain/checkpoint. A truncated audit final line is reported while the validated prefix stays readable. Before the next append, only the incomplete suffix is content-addressed into `audit-tail-fragments`, the ledger is `fsync`-truncated to its exact validated prefix, and the new record is appended. Complete suffix deletion is detected by durable checkpoints. This is locally tamper-evident storage, not signed WORM storage against a local administrator who can modify both history and checkpoints.

The posture store is independent of workspace retention and operational-log rotation. A batch projection adds compact posture evidence to the existing workspace timeline and sends High/Critical degradations to triage, but the mutable workspace is not the source of truth for posture history.

## 9. Desktop user experience

A new `Posture` sidebar group will provide:

- Security Dashboard: score, coverage, last snapshot, severity counts, important controls, and Collect Now.
- Current Protection Status: all settings grouped by Defender, device security, firewall, policy, and security providers.
- Recent Changes: newest-first drift and improvement list.
- Security Timeline: append-only audit history with time, component, severity, direction, and recommended action.
- Snapshot History: immutable history and comparison of any two selected snapshots.
- Detailed Change View: full old/new/source/explanation/recommendation/audit identity drill-down.

Healthy, Changed, Warning, Critical, Improvement, and Unknown states use both text and color. Recent Changes and Timeline include Today, Last 24 Hours, Last Week (rolling seven days), and Critical Only filters. Collection occurs on a worker and posts results to the existing Tk UI queue; Tk widgets and `WorkspaceStore` are changed only on the UI thread.

The existing endpoint-health banner remains separate because it describes IronShield readiness, package trust, policy, storage, and Defender runtime—not the complete Windows posture score.

The six pages are implemented in the existing Tkinter shell, following the architecture decision in section 2. They are not a literal WPF sidecar.

## 10. Verification strategy

Normal tests are fixture-driven, sanitized, offline, and require neither administrator rights nor live security-policy changes.

- Collector tests: healthy, degraded, partial, unsupported, access denied, timeout, malformed JSON, empty output, singleton/array normalization, deterministic ordering, and cancellation.
- Read-only contract tests: approved commands only; no `Set-*`, `Add-*`, `Remove-*`, `Enable-*`, `Disable-*`, registry write/create/delete, or user-controlled script interpolation.
- Snapshot tests: deep immutability, UTC/boot metadata round-trip, canonical hashing, large-object deduplication, corrupt-tail handling, and atomic failure safety.
- Comparison tests: added, removed, modified, unknown, exclusion normalization, stable IDs, reverse comparison, and large-object drift.
- Severity/scoring tests: every required rule, improvement direction, unknown-data safety, score deductions, and coverage.
- Audit tests: required fields, append-prefix preservation, concurrent writers, `fsync`, idempotent commit, chain validation, and tamper/truncation detection.
- Integration tests: healthy first snapshot, degraded second snapshot, identical third snapshot, partial collection, reload, workspace/timeline/triage projection, and correlation.
- Presentation tests: status labels, newest-first ordering, exact filter boundaries, Critical Only, and complete detail text.
- Release tests: recursive package compilation and a packaged/import smoke check.

Live Windows collection is an optional smoke test only. Runtime claims will distinguish fixture-verified behavior from the state actually observable on the current host.

## 11. Implementation sequence and release gate

1. Add immutable domain records, canonicalization, protocols, and fixture-safe sources.
2. Implement and test independent monitors.
3. Implement comparison, severity, scoring, correlation, and immutable persistence.
4. Implement service orchestration, cancellation, low-frequency monitoring, and workspace projection.
5. Add the Posture navigation/pages and filtering.
6. Add CLI collection/history/compare support and report-facing serialization.
7. Update version metadata, README, release-gate recursion, and packaging smoke validation.
8. Run compile checks, the complete unit suite, the release gate, a live read-only collection smoke test, packaged CLI smoke checks, and independent architecture/correctness/security reviews.

All eight steps are implemented. The release evidence records the exact suite count and package checks from the final build. The remaining first-release visibility boundary is explicit: LSA collection proves `RunAsPPL` configuration but does not claim current protected-process runtime activation. Native notifications cover accessible fixed registry scopes; periodic reconciliation remains necessary for providers without one shared notification channel and for changes made while IronShield is closed.

## 12. Final verification evidence

- Recursive compile, 216 unit/integration/failure-simulation tests, clean-corpus smoke validation, and `release_gate.py --require-package` passed.
- A live, non-elevated, read-only Windows collection produced all 21 first-release setting records; permission-limited Defender exclusions remained `Unavailable`, and snapshot/audit integrity validated after persistence.
- Native registry notification startup opened five fixed read-only scopes and shut down cleanly.
- The desktop shell rendered 20 views, including all six Posture pages, and closed cleanly.
- The rebuilt PyInstaller bundle reports version 0.3.0. Its packaged CLI exposes `posture collect`, `posture history`, and `posture compare`; packaged history validated both genesis chains, and the packaged GUI launch/close smoke exited successfully.
- Independent architecture, correctness, and defensive-safety reviews were completed. Their actionable storage, scoring, runtime-proof, coverage-gap, source-hardening, privacy, and package findings were incorporated before the final gate.
- The local bundle is unsigned because no signing certificate was supplied. It is suitable for local validation, not a signed workplace deployment artifact.
