# IronShield

The **dark UI preview** uses the accepted charcoal/cyan design with an evidence-backed
Overview and a separate detailed checks page. Run `dist/evidence-identity/IronShield/IronShield.exe`.
The [evidence identity update](docs/Evidence_Identity_2026-09-22.md) separates file
paths from content, strengthens process attribution, and deduplicates fully
identified Windows events while preserving collection and review history.
See the [dark UI guide](docs/Dark_UI_2026-09-22.md).
The [responsiveness fix](docs/Responsive_UI_2026-09-22.md) moves automatic posture
projection and history reads off the interface thread and reuses navigation controls.
The [scan performance update](docs/Scan_Performance_2026-09-22.md) adds bounded file
workers, cache checkpoints and background collection completion.

**Windows Companion** (Dashboard or Scan → Files) adds a Defender activity timeline,
Defender-owned scan/update controls, active firewall rule details, task/service
inventories with saved comparisons, and current-boot LSA evidence. See the
[Windows Companion guide](docs/Windows_Companion_2026-09-22.md) for coverage and action boundaries.

IronShield works hand in hand with Microsoft Defender to make checking suspicious files understandable. **Scan → Files → Check File with Defender** runs a single-file combined check, with a separate result from each source, detection-history context, and a next step. Defender retains its normal threat actions. See [the combined-check guide](docs/Defender_Joint_Check_2026-09-20.md).

**Refresh Defender Result** follows up without another scan, while Review retains attributed findings and action updates. Effective exclusion checks show either the reported path status or **Coverage not verified**. See [follow-up, Review, and coverage](docs/Defender_Followup_2026-09-20.md).

Evaluation lab: [frozen baseline, 97 evaluation cases, and the next detection gaps](docs/Evaluation_Lab_2026-09-16.md). The default release gate checks the development set; reserved and local-file evaluations are explicit runs.

Latest scanner preview: [literal script analysis and measured results](docs/Script_Analysis_2026-09-16.md). Both development script misses are detected, the quoted-training warning is removed, and one reserved pattern remains missed. Includes the earlier [Roblox compression context and origin clarification](docs/Roblox_Context_2026-09-16.md).

Previous pass: [Office hyperlink and external-content classification](docs/Office_Relationships_2026-09-16.md), with bounded XML inspection and regression results.

Previous pass: [installer and compression scoring fixes](docs/Scanner_Context_2026-09-16.md), measured against the same 25 ordinary-use files, with inspection gaps kept explicit.

Previous pass: [cache, archive, and command-chain hardening](docs/Scanner_Hardening_2026-09-16.md), with regression results and remaining limitations.

Scanner accuracy preview (2026-09-16): [measured results, remaining limits, and preview build](docs/Scanner_Accuracy_2026-09-16.md). The scanner now avoids duplicate extension scoring, distinguishes routine PE capabilities from higher-risk imports, and reports incomplete inspection explicitly.

IronShield is a local Windows security control center for understanding protection settings, maintenance, recent scan coverage, and defensive evidence. It is designed for non-technical users first, with modular read-only collectors and a static malware-risk scanner underneath for extension and testing.

> **Protection boundary:** IronShield's collectors and static scanner are read-only. **Check File with Defender** and the optional **Windows Companion** scan controls request real Defender scans, which may quarantine or remove threats under existing Windows settings. Windows Companion also supports security-intelligence updates and an explicitly confirmed offline-scan restart. These actions are disabled under audit/remediation-blocked policy. IronShield monitors only while the app is open, installs no background service or startup entry, and does not change protection settings. See [the Windows Companion guide](docs/Windows_Companion_2026-09-22.md), [the Personal Security Control Center guide](docs/IronShield_0.4.0_Personal_Security_Control_Center.md), and [the workplace pilot runbook](docs/Workplace_Pilot_Runbook.md).

## What It Includes

- A layered Dashboard with a plain-language **Today's answer** summary, including what changed since the prior trustworthy check, plus overall health score, separate confidence, four domain cards, prioritized attention queue, six defense layers, 30-day trend, recent protection activity, and guided actions.
- Six primary workspace groups—Dashboard, Scan, Review, Protection, Investigate, and Reports—with contextual sub-navigation for advanced tools. The internal `home` and `posture` route keys remain compatible with existing deep links.
- Persistent endpoint-health banner for Defender state, managed policy, local storage, and last-check time. Package-signing status remains a developer/deployment gate and is not shown in the desktop UI.
- Append-only `ironshield.health.v1` assessments that orchestrate posture, endpoint readiness, eligible scan history, Defender events, and unresolved triage evidence without replacing the existing raw posture score.
- Fixture-first, read-only coverage for Windows Update, pending restart, Defender security-intelligence and scan context, Controlled Folder Access, OS-volume encryption, and UAC.
- Read-only Security Posture Monitoring for Defender protection and exclusions, HVCI, LSA protection, VBS, Secure Boot, Windows Firewall profiles, the vulnerable-driver blocklist, Exploit Protection, SmartScreen, Fast Startup, scan-history summary, and installed antivirus providers.
- Six Protection pages for the existing posture score and coverage, current protection status, recent changes, append-only security timeline, immutable snapshot history, and detailed change review, with Today, Last 24 Hours, Last Week, and Critical Only filters.
- Content-addressed posture snapshots and a locally tamper-evident hash-chained audit ledger. High/Critical degradations are projected into the existing evidence timeline and triage without making the mutable workspace authoritative.
- Native Windows registry change notifications trigger debounced posture collection for fixed security-policy scopes; startup and 15-minute reconciliation cover firmware, CIM, WMI, missed, and offline changes.
- First-run workplace onboarding that explains audit mode, local evidence, and why Defender remains active.
- Guided Health Check view with a durable parent session, step-by-step collector/provider outcomes for Downloads scan, startup audit, process snapshot, behavior/network snapshot, fresh Windows posture, and a final reconciled health assessment. Failed, stale, partial, and permission-limited outcomes remain explicit coverage limits.
- A local Security Change Diary under Investigate that compares only completed Guided Checks with validated health assessments. It explains authoritative posture, assessed-health, and coverage transitions as **Expected**, **Worth Reviewing**, or **Needs Attention**, with observation time, source, limitations, and a safe read-only or guided native next step.
- Workspace v2 evidence ledger for collection runs, evidence items, related-evidence links, provider coverage, and user action history.
- Investigations view with a local evidence timeline, related-evidence panel, and search across evidence, triage, cases, notes, hashes, paths, endpoints, statuses, and reason text.
- Case Workspace for investigation notes, attached triage items, and evidence bundle export.
- Triage Queue that turns suspicious scan, startup, process, behavior, network, and timeline evidence into reviewable items with statuses.
- Baselines and Change History for comparing current startup, process, and network state against a saved known-good snapshot, with diff history preserved in workspace state.
- Read-only NTFS USN Change Journal checkpointing for bounded file create, delete, rename, content, metadata, and permission-change deltas. Checkpoints preserve journal identity and cursor integrity, and exact nearby paths can correlate with Defender evidence without assigning process attribution.
- Download Origin Chain analysis that normalizes local `Zone.Identifier` metadata, sanitizes source/referrer URLs, carries origin context into safely inspected archive members, and correlates exact paths with scan and USN evidence without contacting any recorded host.
- Trust/Allowlist Center for auditable hash and path allow decisions while preserving original risk evidence.
- File malware-risk scanner with explainable scoring.
- SHA-256 hashing and a stat-based scan cache so unchanged files reuse prior results.
- Live folder watcher that scans new or changed files.
- Scan session card with progress, current path, and cancellation for long file scans.
- Archive inspection with strict limits for total expanded size, file count, recursion depth, per-entry scan size, and timeout.
- Reversible quarantine vault with metadata for original path, hash, detection reasons, date quarantined, restore preflight, hash validation, and permanent delete.
- Read-only startup audit for common Run keys and Startup folders.
- Read-only process snapshot that highlights suspicious locations and unsigned or invalidly signed executables where Windows signature data is available.
- Read-only behavior and network snapshot for current process parent-child patterns, outbound TCP endpoints, local first-seen endpoint context, and offline indicator matches.
- Optional read-only event-log timeline from existing Sysmon, Security 4688, PowerShell 4104, and Microsoft Defender Operational providers when those logs are available. Defender coverage currently normalizes ASR 1121/1122, Controlled Folder Access 1123/1124, Network Protection 1125/1126, and configuration-change 5007 events.
- Bounded PE static analysis for header anomalies, section anomalies, section entropy, overlay data, packer markers, suspicious import clusters, embedded scripts, Office macro containers, shortcut launchers, and known offline signatures.
- Clean-corpus regression harness for checking known-good folders before tuning scanner scores.
- Report export to HTML, Markdown, and JSON, including the Security Change Diary, grouped Defender Controls, Download Origin Chains, and bounded File Change Journal sections.
- Case bundle v2 export with manifest hashes, linked evidence, timeline, related-evidence links, provider/run context, and no suspicious binary copying by default.
- Offline release gate script for compile checks, unit tests, and clean-corpus validation.

## Health Score and Confidence

The Dashboard's overall health score is an orchestration layer over current Windows posture, endpoint readiness, completed broad IronShield scans, Defender activity, and unresolved triage evidence. It does not replace the existing posture score or raw evidence. The four visible domains are:

| Domain | Overall weight | What it covers |
| --- | ---: | --- |
| Protection configuration | 40% | Defender antivirus, real-time, cloud, behavior, tamper and Controlled Folder Access settings; firewall profiles; SmartScreen |
| Device security | 20% | Memory Integrity, LSA protection, VBS, Secure Boot, vulnerable-driver blocklist, OS-volume encryption, and UAC |
| Security maintenance | 15% | Windows Update, pending restart, Defender intelligence age, Defender scan recency, and IronShield broad-scan freshness |
| Threat activity | 25% | Unique unresolved evidence observed in the last 30 days |

Health and confidence answer different questions. The score measures the known protection state. Confidence measures how much applicable evidence is known and current. Unknown, unsupported, permission-limited, timed-out, malformed, and stale provider results do not become healthy or disabled; they are excluded from the known-score denominator and lower confidence. Confidence is High at 85% or more, Medium from 60% through 84%, and Low below 60%. If no signals are known, the Dashboard shows **Not enough data** instead of a zero score.

Applicable coverage gaps also appear in **Needs attention**, after safety caps and known scored deductions. Each gap keeps its provider state and explains what could not be verified; it never invents a healthy or disabled result. The Monitoring Coverage card shows weighted coverage together with the known/applicable signal count.

The Dashboard's **Today's answer** panel condenses the same assessment into six daily questions: whether the device is broadly okay, the top attention item and its observation time, why it matters, the safe next step and its action boundary, a count of stale, missing, permission-limited, or otherwise incomplete evidence, and what changed since the prior trustworthy Guided Check. It does not add a second score or persistence path.

Threat activity begins at 100 and deducts 40, 20, 8, or 2 points for each unique unresolved Critical, High, Medium, or Low item, capped at a 100-point deduction. Only `New`, `Reviewing`, `Suspicious`, `Needs Expert Review`, and `Needs Follow-up` items count. Older-than-30-day, resolved, benign, allowed, ignored, or quarantined evidence stays in history without depressing the current score.

Only completed Guided Check, Downloads, folder, or USB scans refresh broad-scan health. The freshness score is 100 at 0–7 days, 75 at 8–14 days, 40 at 15–30 days, and 0 after 30 days or before the first eligible scan. Single-file and watcher scans never reset that clock.

Disclosed safety caps prevent a good average from hiding a serious weakness:

- Defender Antivirus or real-time protection known disabled caps the overall score at 39.
- No active antivirus provider caps it at 29.
- Active unresolved Critical evidence caps it at 49.
- Secure Boot or the Public Firewall profile known disabled caps it at 69.

Assessments use the `ironshield.health.v1` schema and are appended under the existing application-data root after startup reconciliation, posture collection, eligible scan completion, and triage changes. Startup, process, behavior/Defender-event, and watcher evidence refreshes the assessment when it can change current threat activity or source state. Suspicious watcher findings can affect threat activity, but watcher runs still never refresh broad-scan freshness. Routine reconciliations with identical source-state hashes are deduplicated. Each user-completed Guided Check retains its own validated final observation even when state is unchanged, so the parent session can reference a durable assessment and the Change Diary can compare two actual completed checks. The Dashboard plots the final assessment for each day over the latest 30 days; confidence remains visible even when the score is unavailable.

Recent protection activity combines health assessments, posture changes, workspace actions, Defender protection-control events, and completed eligible broad scans. Watcher and single-file runs are omitted from the broad-scan activity projection.

## Safety Model

IronShield is defensive only. It never launches suspicious files, detonates samples, installs persistence, exploits software, opens credential stores, installs drivers or services, starts packet capture, or attempts destructive automatic cleanup. File scanning reads bytes and metadata. Archive scanning inspects entries in memory with safety limits instead of extracting an archive to disk. Startup, process, behavior, and network checks are read-only local snapshots.

Security Posture Monitoring is also read-only. It uses fixed source-controlled PowerShell queries only for supported Windows read cmdlets and CIM providers, opens allowlisted registry values with read access, and uses `RegNotifyChangeKeyValue` only as a change signal. It never calls setting, enable, disable, add, remove, or registry-write operations. Monitoring runs while IronShield is open; it does not install a service, scheduled task, or startup entry.

Dashboard recommendations explain why the control matters, show the current evidence and observation time, and describe what the action will open. IronShield opens only allowlisted Windows Security or Settings pages after a user presses the corresponding button. Opening a page does not change a setting; if Windows cannot open it, IronShield shows an instructional fallback.

Quarantine is the one intentional remediation action: it moves a selected file into a local vault and records metadata so the item can be restored. Permanent delete is available only for files already inside the quarantine vault and requires an explicit user action.

Signature data is treated as context, not a verdict. A signed file is not automatically safe, and an unsigned file is not automatically malicious.

USN collection opens an existing NTFS journal read-only. IronShield never creates, enables, resizes, disables, or deletes a change journal and never elevates itself. Windows normally requires an administrator context to query and read the journal; permission limits are reported as provider status.

Download-origin collection opens only the local `Zone.Identifier` alternate data stream. IronShield never contacts source/referrer URLs and removes URL credentials, query strings, fragments, and unknown private field values before evidence is persisted or reported.

## Setup

IronShield uses the Python standard library. Python 3.11 or newer is recommended.

```powershell
cd E:\IronShield
python -m ironshield
```

You can also double-click `IronShield.pyw` on a Windows machine with Python file associations configured.

By default, IronShield stores cache, workspace, and quarantine data under `%LOCALAPPDATA%\IronShield` on Windows. If that location is not writable, it falls back to `.ironshield-data` in the current working directory. Workspace state is stored as `ironshield.workspace.v2` JSON and migrates the earlier v1 shape with a `.v1.bak` backup.

## Windows App Bundle

To build a click-to-open Windows bundle, run:

```powershell
cd E:\IronShield
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows.ps1
```

The build output is `dist\IronShield\IronShield.exe`. Ship the whole `dist\IronShield` folder, not only the `.exe`, because the one-folder bundle contains Python and Tkinter support files next to the launcher.

If PyInstaller is already installed and you do not want the script to install it, add `-SkipPyInstallerInstall`.

Workplace builds must be Authenticode-signed and validated:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows.ps1 `
  -SigningThumbprint "CERTIFICATE_THUMBPRINT" -RequireSigning
python .\scripts\release_gate.py --require-package --require-package-signature
```

The bundle includes a SHA-256 release manifest, CycloneDX SBOM, and build metadata. The Intune install, detection, uninstall, and rollback scripts are under `deployment\intune`.

## Managed Endpoint Commands

The packaged `IronShieldCLI.exe` console executable and `python -m ironshield` support headless workplace commands. `IronShield.exe` remains the windowed desktop application.

```powershell
python -m ironshield --policy .\config\workplace-pilot-policy.json health --json
python -m ironshield --policy .\config\workplace-pilot-policy.json health-score --json
python -m ironshield --policy .\config\workplace-pilot-policy.json scan "$env:USERPROFILE\Downloads" --profile workplace-pilot --json
python -m ironshield --policy .\config\workplace-pilot-policy.json export-support-bundle .\IronShield-Support.zip
python -m ironshield posture collect --json
python -m ironshield posture history
python -m ironshield posture compare OLDER_SNAPSHOT_ID NEWER_SNAPSHOT_ID --json
```

The existing `health --json` command is unchanged: it reports endpoint/package readiness using `ironshield.endpoint-status.v1` and fails closed when Defender active real-time state cannot be verified. The additive `health-score --json` command returns the latest reconciled `ironshield.health.v1` assessment, including domains, confidence, evidence, deductions, and disclosed caps. Support bundles are metadata-only and exclude workspace evidence, quarantined files, the scan cache, and file contents.

## Usage

1. Open IronShield. It reconciles local evidence and displays the Dashboard without changing Windows settings.
2. Read the overall score together with confidence, then review the four domain cards and the prioritized **Needs attention** queue.
3. Use **Run Full Check**, **Scan Downloads**, **Review Findings**, or **Collect Posture** as appropriate. Full Check records all collector outcomes, obtains fresh posture, and reconciles one final health assessment. A Windows Security or Settings page opens only after you choose its explicit action.
4. Watch the scan session card during larger scans, and use Cancel Scan if you need to stop.
5. Use Review to mark findings Benign, Suspicious, Reviewing, or Needs Expert Review. File Scanner also exposes those review outcomes beside the evidence.
6. Open Investigations to review the evidence timeline, search for a hash/path/process/endpoint/reason, and inspect related local evidence.
7. Create a Case to group related triage items, notes, and evidence.
8. Review Defender control events in Behavior/Network or Investigations. Block events are Medium review signals, while audit and configuration events stay Low unless other evidence supports escalation. Exact process and target paths can link these events to local process or file evidence.
9. In Baselines, use Checkpoint Volume to save the current cursor of an existing NTFS USN journal. Later, select that checkpoint and use Read File Changes to ingest a bounded delta. A reset warning means the journal was replaced, truncated past the checkpoint, or otherwise cannot prove continuous history.
10. Scan a downloaded file or archive, then open Investigations or an exported report to review its Download Origin chain: Windows zone, sanitized source/referrer host, current storage context, archive ancestry, and exact-path USN correlations.
11. Review PowerShell Event ID 4104 timeline evidence from Behavior/Network or Investigations. Script block text is displayed as inert evidence, with matched rules, risk contribution, raw message/XML when available, and a local Reviewed/Benign/Suspicious/Needs Follow-up state.
12. Review detections in File Scanner. Each item shows a risk score and exact reasons such as suspicious extension, script file, high entropy, PE anomalies, suspicious import clusters, encoded PowerShell, Office macro containers, shortcut launchers, archive contents, internet-downloaded metadata, suspicious path, unsigned file, or invalid signature.
13. In unmanaged local mode, quarantine selected suspicious files only after reviewing the reason text and restore preflight details. Workplace audit policy displays these controls as disabled.
14. Save a Baseline after a clean review, then compare later snapshots for changes.
15. Open Protection and collect a read-only snapshot. Review the original posture score together with coverage, and treat unavailable values as collection gaps rather than disabled protections.
16. Use Snapshot History to compare any two snapshots. Open Recent Changes or Security Timeline to inspect old/new values, source, severity, direction, explanation, and recommended defensive action.
17. After two completed Full Checks, open **Investigate > Change Diary** to review what changed, why it matters, evidence and comparison limits, and the safe next step. The first completed check establishes the initial trustworthy comparison point; a manually saved Baseline is not substituted for it.
18. Generate HTML, Markdown, JSON reports, or export a v2 case evidence bundle from Cases.

## Scanner Scoring

The scanner adds small explainable scores for each reason and caps the result at 100.

- Suspicious extension: file type is commonly used for scripts or launchers.
- Script file: file can run commands in a script host.
- High entropy: bytes look packed, encrypted, or compressed.
- PE header anomaly: executable structure is malformed, truncated, or points outside the available file data.
- PE section anomaly: executable sections have risky layout, such as writable/executable sections, overlaps, or entry point mismatch.
- High-entropy PE section: a meaningful PE section has entropy consistent with packing, encryption, or compression.
- Large PE overlay: extra data after mapped PE sections can indicate appended payloads, installers, or packing.
- Packer or obfuscator marker: static PE or string markers resemble known packers such as UPX-style layouts.
- Suspicious PE import cluster: imports match high-signal combinations such as process injection, downloader, persistence, credential, or anti-analysis APIs.
- Embedded script behavior: static strings contain script-host and execution/download chains.
- PowerShell encoded command: a static `-EncodedCommand` payload could be decoded and inspected for execution or download behavior.
- Living-off-the-land command chain: static strings reference trusted Windows utilities with execution or download markers.
- Office macro container: an Office document includes VBA macro project markers.
- Office external relationship: an Office document references an external template or relationship.
- Office auto-run macro behavior: macro strings include auto-open and execution markers.
- Shortcut command chain: a shortcut contains command or network launch strings.
- Shortcut remote target: a shortcut references a UNC path that may launch remote content.
- Masqueraded executable extension: the filename presents as a document or media type before a runnable suffix, such as `invoice.pdf.lnk`.
- Known signature match: bytes match a bundled offline signature rule.
- DLL in user-writable path: a DLL is staged in a user-writable location commonly abused for sideloading.
- Internet-downloaded file: Windows Zone.Identifier metadata is present.
- Suspicious path: file is in a location commonly abused for staging or persistence.
- Unsigned file: executable lacks Authenticode signature, used as context only.
- Invalid signature: executable has a non-valid Authenticode status.
- Archive contents: archive contains suspicious entries.
- Archive safety limit: archive could not be fully inspected within configured safety boundaries.

## Limitations

- Archive support is limited to formats handled safely by the Python standard library, primarily ZIP and TAR variants.
- Archive entries with absolute paths or `..` traversal names are flagged and are never extracted by IronShield.
- Windows Authenticode checks use PowerShell `Get-AuthenticodeSignature`; if unavailable, signature checks are skipped instead of blocking scans.
- Process paths may be unavailable for protected system processes.
- Behavior findings use current process and network snapshots only. True historical process creation, mass file writes, registry change attribution, LSASS handle access, TLS fingerprints, and high-confidence beaconing require future event-log, Sysmon, ETW, or packet telemetry support.
- Event-log timeline support reads only providers that already exist on the machine. IronShield does not install Sysmon, enable Windows auditing, or modify logging policy.
- Defender Operational coverage is intentionally limited to event IDs 1121, 1122, 1123, 1124, 1125, 1126, and 5007 in this pass. Unknown Defender IDs are not assigned a protection-control verdict.
- Defender block, audit, and configuration events are evidence, not full attribution. A block can identify suspicious activity worth review, while an audit or setting change can also be expected policy or administrative behavior.
- USN support currently targets drive-letter NTFS volumes and version 2 change records. Windows requires administrator privileges for journal operations; IronShield reports permission limits and does not request elevation.
- Journal records do not identify the responsible process or user. Full paths may be unavailable for deleted files, old rename names, protected files, or file references that no longer resolve. Journal replacement or retention truncation creates an explicit evidence gap and requires a new checkpoint.
- Download-origin metadata can be absent, removed, or lost across filesystems and extraction tools. Source/referrer fields are stored clues rather than independently verified history, archive inheritance does not prove extraction, and the current path does not identify a downloader.
- PowerShell script-block timeline details are treated as inert evidence. IronShield displays and stores recovered script text but does not execute it.
- Network indicators are offline and local. IronShield does not query cloud reputation services by default.
- The scanner is heuristic and local. It does not contact cloud reputation services and does not claim malware certainty.
- Security posture visibility depends on Windows version, exposed APIs, current privileges, and provider availability. Unknown, unsupported, timed-out, or permission-limited values are reported as coverage gaps and are never silently treated as disabled or healthy.
- Windows Update, Defender, BitLocker/device-encryption, and registry-backed collectors can be unavailable or partially visible on older Windows builds, devices using another antivirus provider, managed devices, or non-elevated sessions. Fixture coverage proves normalization behavior; the Dashboard reports the actual live provider state separately.
- The overall score is a prioritization aid, not a guarantee that a device is safe. A high score cannot prove the absence of malicious activity, and a low-confidence score should be read as incomplete coverage.
- Change Diary classifications prioritize review; they do not prove cause, attribution, or malicious activity. Only a known High/Critical degradation becomes **Needs Attention**. Ambiguous changes, stale or permission-limited inputs, and coverage loss remain **Worth Reviewing**; improvements and restored coverage are **Expected**.
- Automatic startup-entry differences remain deferred until every startup location exposes coverage-safe provider outcomes. Process persistence remains deferred until the same subject is observed across the required comparable sessions. Network first-seen data, USN records, signatures, raw score movement, and Defender events are contextual evidence and are not definitive Change Diary signals on their own.
- HVCI and VBS are scored healthy only when runtime state is exposed by Device Guard. LSA monitoring currently proves `RunAsPPL` configuration, not current protected-process activation. Exploit Protection is hashed and compared but excluded from the aggregate score because several mitigation fields have inverse or version-dependent semantics.
- The posture UI is integrated into IronShield's existing Python/Tkinter desktop shell. A literal WPF implementation would require a future whole-shell migration rather than a separately owned sidecar runtime.
- Native posture notifications cover accessible fixed registry scopes. The 15-minute fallback is still required for CIM, firmware, WMI, unavailable notification keys, changes while IronShield is closed, and sources without one shared supported notification channel.
- The posture audit hash chain is locally tamper-evident, not signed WORM storage against a local administrator. Keep exported evidence under appropriate organizational retention and access controls.

## Extending Scanner Modules

The scanner lives in `ironshield/scanner.py`. To add a detection:

1. Add a `DetectionReason` with a stable `code`, plain-language `label`, detailed explanation, and bounded score.
2. Keep detection static: read file bytes or metadata only.
3. Add unit tests under `tests/` that prove the reason appears and that clean files are not over-scored.
4. Update this README if the reason is user-visible.

Useful modules:

- `ironshield/evidence.py`: collection runs, evidence items, links, and user actions.
- `ironshield/timeline.py`: investigation timeline projection.
- `ironshield/correlation.py`: transparent local related-evidence rules.
- `ironshield/search.py`: in-memory workspace search.
- `ironshield/providers.py`: provider coverage/status records.
- `ironshield/defender_events.py`: fixture-first Defender Operational XML/record normalization and timeline conversion.
- `ironshield/health/`: immutable `ironshield.health.v1` models, scoring and confidence engine, append-only history, reconciliation service, Dashboard presentation state, and Windows settings allowlist.
- `ironshield/change_diary.py`: completed-check validation, conservative health/posture/coverage comparison, category policy, and Workspace v2 projection.
- `ironshield/posture/`: immutable posture models, fixed read-only Windows sources, modular monitors, native registry change signals, scoring/comparison engines, forensic storage, workspace projection, and presentation filtering.
- `ironshield/posture_ui.py`: the six posture pages integrated into the existing Windows desktop shell.
- `ironshield/usn_journal.py`: fixture-first checkpoint/delta normalization plus the bounded Windows read-only USN adapter.
- `ironshield/download_origin.py`: fixture-first `Zone.Identifier` parsing, URL privacy redaction, storage-context classification, live read-only ADS collection, and archive-origin inheritance.
- `ironshield/scanner.py`: file and archive scoring.
- `ironshield/cache.py`: unchanged-file scan cache.
- `ironshield/quarantine.py`: reversible vault.
- `ironshield/workspace.py`: cases, triage, allowlist, baselines, and case bundle export.
- `ironshield/audits.py`: startup and process read-only checks.
- `ironshield/pe.py`: bounded PE parsing and PE anomaly extraction.
- `ironshield/static_rules.py`: bundled offline static signatures and embedded-script checks.
- `ironshield/telemetry.py`: read-only behavior and network snapshot collection.
- `ironshield/quality.py`: known-clean corpus regression reporting.
- `ironshield/safe_io.py`: temp-file plus atomic-replace text writes.
- `ironshield/reports.py`: HTML, Markdown, and JSON export.
- `ironshield/app.py`: Tkinter desktop GUI.

## Tests

Run the standard-library test suite:

```powershell
cd E:\IronShield
python -m unittest discover -s tests
```

The tests cover health weights, confidence, freshness boundaries, triage filtering, safety caps, routine source deduplication, durable completed-check observations, Guided Check parent/child and coverage contracts, conservative Change Diary classification/projection, corrupt-tail recovery, schema and CLI JSON, Windows settings actions, Dashboard presentation state, collector normalization, scanner reasons and caching, quarantine and restore/delete behavior, report generation and HTML escaping, archive safety limits, Defender Operational integration, USN checkpoint/cursor safety, and Download Origin parsing/privacy/correlation. Sanitized health collector fixtures include enabled, disabled, unsupported, permission-limited, malformed, timed-out, and not-applicable states under `tests/fixtures/health_collectors`.

To validate a known-clean folder before changing scanner rules:

```powershell
cd E:\IronShield
python .\scripts\validate_clean_corpus.py C:\Path\To\KnownClean --output .\clean-corpus-report.json
```

The command exits with code `1` if any file scores at or above the threshold. It writes `ironshield.clean-corpus-report.v1` JSON when `--output` is provided.

For an offline release gate:

```powershell
cd E:\IronShield
python .\scripts\release_gate.py
```

The gate runs compile checks, unit tests, and clean-corpus validation when `validation\clean-corpus` exists.

The three-file repository corpus is only a smoke fixture. Workplace graduation requires at least 10,000 representative approved files plus completed 30-day pilot metrics:

```powershell
python .\scripts\evaluate_pilot_readiness.py `
  .\validation\workplace-clean-corpus-report.json `
  .\validation\pilot-metrics.json
```

## Case Evidence Bundles

Case bundles are exported from the Cases view. Each bundle contains:

- `case-bundle.json`: case metadata, attached triage items, linked evidence, related-evidence links, timeline, runs, current snapshots, behavior context, and allowlist context.
- `case-manifest.json`: schema, source run IDs, and SHA-256 hashes of exported bundle files.
- `case-notes.md`: human-readable notes, triage table, evidence, and timeline.
- `case-summary.html`: escaped browser-readable summary.

Suspicious binaries are not copied into case bundles by default.

### Reliability preview (2026-09-20)

The current preview adds stable file inspection, recoverable quarantine, concurrent evidence saves, explicit coverage gaps, enforced scan/watch policy, and redacted exports. See [the reliability notes](docs/Reliability_2026-09-20.md) for recovery behavior and verification limits. VirusTotal is not connected.
