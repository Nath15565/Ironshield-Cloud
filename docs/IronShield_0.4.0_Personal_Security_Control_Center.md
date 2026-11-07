# IronShield 0.4.0 Personal Security Control Center

## Purpose and protection boundary

IronShield is a local, read-only companion to Microsoft Defender. It brings Windows protection settings, Defender health, IronShield scan history, unresolved evidence, and collection freshness into one explainable Dashboard.

IronShield does not replace antivirus. It does not install a service, scheduled task, startup entry, or tray process. It monitors only while the desktop app is open and uses the existing startup and 15-minute reconciliation cycle. It never silently changes a Windows protection setting. Quarantine remains available only through IronShield's existing explicit, policy-controlled workflow.

## Reading the Dashboard

Always read the health score and confidence together:

- **Health score** summarizes the protection state that IronShield can currently prove.
- **Confidence** reports how much applicable evidence is known and current.
- **Health label** translates the score into a plain-language state.
- **Trend** compares the current assessment with recent daily assessments.
- **Last refresh** shows when the assessment was produced.

Unknown, unsupported, permission-limited, timed-out, malformed, or stale data is a coverage gap. It is excluded from the known-score denominator and lowers confidence; it is never silently converted into a healthy or disabled setting. If IronShield has no known signals, it displays **Not enough data**, not a score of zero.

Confidence levels are:

| Confidence | Known applicable evidence |
| --- | ---: |
| High | 85% or more |
| Medium | 60% through 84% |
| Low | Less than 60% |

## Four health domains

The overall score uses four independently visible domains:

| Domain | Weight | Included controls |
| --- | ---: | --- |
| Protection configuration | 40% | Defender antivirus, real-time protection, cloud protection, behavior monitoring, Tamper Protection, Controlled Folder Access, Domain/Private/Public firewall profiles, and SmartScreen |
| Device security | 20% | Memory Integrity, LSA protection, virtualization-based security, Secure Boot, vulnerable-driver blocklist, OS-volume BitLocker/device encryption, and UAC |
| Security maintenance | 15% | Windows Update availability, pending restart, Defender intelligence age, Defender scan recency, and IronShield broad-scan freshness |
| Threat activity | 25% | Unique unresolved triage evidence observed during the last 30 days |

Each domain card shows its score, evidence coverage, and strongest current deduction. Open the card to see the source, evidence, observation time, explanation, and recommended action for every signal.

The health assessment is an orchestration layer. IronShield preserves the existing raw posture score, posture snapshots, and posture schemas for compatibility and forensic review.

## Threat activity rules

Threat activity starts at 100. Each unique unresolved item observed within the last 30 days deducts:

| Severity | Deduction |
| --- | ---: |
| Critical | 40 points |
| High | 20 points |
| Medium | 8 points |
| Low | 2 points |

Threat deductions are capped at 100 points. The unresolved states are `New`, `Reviewing`, `Suspicious`, `Needs Expert Review`, and `Needs Follow-up`.

Items marked resolved, benign, allowed, ignored, or quarantined remain in history but do not lower the current score. Evidence older than 30 days also remains available without depressing the current score. Resolving an item causes the next assessment to reflect the new state; it does not delete the older assessment or evidence.

## Scan freshness rules

Only these completed broad scans refresh IronShield scan health:

- Guided Check
- Downloads scan
- Folder scan
- USB scan

Single-file and watcher scans do not reset the broad-scan clock. Cancelled, failed, or incomplete scans do not count.

| Time since latest eligible completed scan | Freshness score |
| --- | ---: |
| 0–7 days | 100 |
| 8–14 days | 75 |
| 15–30 days | 40 |
| More than 30 days, or no eligible scan | 0 |

A clean scan cannot conceal a known disabled protection. Scan freshness contributes only to the maintenance domain, and the safety caps below still apply.

## Disclosed safety caps

After the weighted score is calculated, IronShield applies the strongest applicable cap:

| Known condition | Maximum overall score |
| --- | ---: |
| Defender Antivirus or real-time protection disabled | 39 |
| No active antivirus provider | 29 |
| Active unresolved Critical evidence | 49 |
| Secure Boot or Public Firewall disabled | 69 |

The Dashboard shows every applied cap and the evidence that triggered it. Missing data does not trigger a disabled-state cap; it lowers confidence instead.

## Needs attention and defense layers

The **Today's answer** panel at the top of Dashboard summarizes whether the device is broadly okay, the highest-priority item and its observation time, why it matters, the safe next step, any stale, missing, permission-limited, or otherwise incomplete evidence, and what changed since the prior trustworthy Guided Check. It is a compact presentation of the existing health assessment and Change Diary, not a second score or a remediation engine.

The **Needs attention** queue places safety-cap items first, then orders known scored deductions by severity and age. Applicable unknown, unsupported, permission-limited, timed-out, malformed, and stale signals follow as coverage gaps. Coverage gaps preserve the collector's actual provider state and lower confidence without being treated as healthy or disabled. Every recommendation includes:

- **Why this matters**
- current evidence
- last observation time
- recommended next step
- what the optional Windows action will open

The six defense-layer cards group related information into:

1. Defender
2. Firewall and Network
3. Device Security
4. Updates and Intelligence
5. Scan and Threat Activity
6. Monitoring Coverage

Monitoring Coverage shows weighted coverage plus the number of known signals out of all applicable signals. The recent protection activity list combines health assessments, posture changes, workspace actions, Defender protection-control events, and completed eligible broad scans. Single-file and watcher runs do not appear as broad-scan activity.

Color is never the only status indicator. Labels, status pills, evidence text, focus outlines, and keyboard navigation remain available throughout the Dashboard.

## Security Change Diary

**Investigate > Change Diary** answers "what changed since last time?" after a completed Full Check. A trustworthy comparison point is a durable Guided Check session in which all five collectors settled and a fresh, immutable final `ironshield.health.v1` assessment was reconciled. The session retains each collector/provider outcome, child run IDs, freshness, failures, permission limits, domain comparability, the posture snapshot reference, and the final health-assessment reference. A partial collector result may still produce a validated health observation, but its missing coverage remains visible and is never treated as a clean empty result.

The first completed Full Check establishes the initial comparison point. A manually saved startup/process/network Baseline is useful for its existing manual workflow, but it is not silently promoted into an automatic Change Diary baseline.

Diary items are categorized conservatively:

- **Needs Attention**: only a known High or Critical degradation.
- **Worth Reviewing**: an ambiguous transition, coverage loss, stale or permission-limited input, or other non-definitive change.
- **Expected**: an improvement or restored evidence coverage.

Every item shows what changed, why it matters, observation time, evidence source and strength, comparability/coverage limitations, a safe next step, and the action boundary. Guided native actions open only allowlisted Windows Security or Settings pages after a user presses the button. IronShield does not make the change.

The initial slice compares validated health assessments and authoritative posture/coverage transitions. Startup-entry differences remain deferred until source coverage can make absence meaningful. Process persistence remains deferred until the same process is observed across the required comparable sessions. Network first-seen data, USN records, signatures, raw score movement, and Defender events remain contextual evidence and are not definitive diary signals by themselves.

## Quick actions

- **Run Full Check** creates a durable Guided Check session, runs the Downloads, startup, process, behavior/network, and fresh posture collectors, then records one final reconciled health assessment after every collector settles.
- **Scan Downloads** starts a Downloads scan.
- **Review Findings** opens the existing review workflow.
- **Collect Posture** performs a new read-only posture collection.
- A recommendation-specific action can open an allowlisted Windows Security or Settings page.

Windows actions run only after a button press. Opening a page does not enable, disable, install, restart, update, or remediate anything. If Windows cannot open the target page, IronShield displays instructions instead. Arbitrary URIs are not accepted.

## Collection and local history

New fixture-first collectors read:

- Windows Update availability and last successful update context
- pending-restart indicators
- Defender security-intelligence version and age
- Defender quick/full scan context
- Controlled Folder Access
- OS-volume BitLocker/device-encryption state
- UAC `EnableLUA`

Collectors use fixed source-controlled PowerShell operations and read-only registry access. They do not require elevation for their tests and do not modify the live system. A live provider may still be unsupported or inaccessible in the current Windows edition, policy, or user context; IronShield reports that provider state honestly.

Assessments use the `ironshield.health.v1` schema and are stored as an append-only history under the same application-data root as the existing workspace and posture history. IronShield assesses after startup reconciliation, posture collection, eligible scan completion, and triage changes. Startup, process, behavior/Defender-event, and watcher evidence also refreshes the assessment when it can change threat activity or the recorded source state. Suspicious watcher evidence can therefore lower threat activity, while the watcher run remains ineligible for broad-scan freshness. Routine reconciliations with identical source-state hashes are deduplicated. A user-completed Guided Check retains its own immutable final observation even if the observed state is unchanged, allowing two actual completed sessions to be compared without creating a parallel diary store. Re-observing unresolved evidence or collecting a new Defender event changes the source state without inventing extra risk. If a partial final record is found after an interrupted write, the valid prefix is retained and the corrupt tail is quarantined for inspection.

The 30-day chart displays the final assessment recorded for each day. Score and confidence are plotted separately so improved collection coverage is not mistaken for improved protection. If no score is available, the confidence line remains visible and the chart labels the score as unavailable.

## Command-line use

Return the current personal health assessment:

```powershell
python -m ironshield health-score --json
```

The output is an `ironshield.health.v1` object with the score, confidence, domains, signals, deductions, safety caps, and source-state hash.

The existing endpoint-readiness command is unchanged:

```powershell
python -m ironshield health --json
```

It continues to return `ironshield.endpoint-status.v1`, including managed-policy, Defender readiness, package signature, and storage checks. These two commands intentionally answer different questions.

## Privacy and limitations

Health assessment is local-first. IronShield does not upload health history, contact evidence URLs, or use cloud reputation by default. Raw Defender and Windows data is summarized into explainable local evidence.

A health score is a prioritization aid, not proof that a computer is safe. A high score cannot prove the absence of malware. A low-confidence score indicates incomplete visibility, not necessarily poor protection. Microsoft Defender remains the primary protection engine and should stay active.
