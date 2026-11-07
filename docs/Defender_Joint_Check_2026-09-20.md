# IronShield + Microsoft Defender: single-file checks

This document records the initial implementation. See [the follow-up guide](Defender_Followup_2026-09-20.md) for the current refresh, Review, exclusion-query, versioned-storage, and validation additions.

IronShield works hand in hand with Microsoft Defender: make checking suspicious files simple, show the evidence clearly, and help users decide what needs attention. This preview adds a shared workflow without combining the two products' findings into an artificial risk score.

## Using it

Open **Scan → Files → Check File with Defender**, then select one local file. The label beside the button explains that Defender may quarantine or remove threats under its existing settings. **Scan File** and **Scan Folder** continue to run static analysis only.

The combined result shows IronShield's score, reasons, limits, SHA-256, and archive findings beside Defender's scan-command status, fresh and historical matching detection records, protection state, and security-intelligence version. **Open Windows Security** opens the native app; **Save Result** exports JSON. **Last Combined Check** reopens the latest retained report with its original time, without starting another scan.

CLI equivalent:

```powershell
.\IronShieldCLI.exe check-file "C:\Users\Me\Downloads\example.zip" --output combined-result.json
```

This explicitly requests a Defender custom scan with normal remediation behaviour. It never disables remediation or protection and does not restore Defender-quarantined items. Output cannot overwrite the selected target. Exit 0 means a result was obtained, including a detection; it does not mean safe. Exit 6 means an incomplete combined operation or changed target. Invalid policy remains exit 3; a target/output collision returns 4.

## Evidence and action boundaries

1. Validate one regular local file and permitted scan roots. Refuse folders, network/device paths, alternate data streams, and links/reparse points.
2. Read Defender state and existing matching history before reading target contents. Real-time protection may act during IronShield's read.
3. Run uncached static analysis. Recheck identity and SHA-256 before requesting the Defender scan. Do not silently substitute a changed or disappeared file.
4. Request `Start-MpScan -ScanType CustomScan -ScanPath` using fixed PowerShell code and an environment-data path. Use system Windows PowerShell, module-qualified cmdlets, structured JSON, and a shared deadline.
5. Read matching history again. A fresh record must have an ID, differ from the baseline, name the exact path (including explicit archive-container resources), and carry a timestamp inside this check. Old, unchanged, undated, future-dated, or unidentifiable records remain historical. Preserve history even if the second query drops it.
6. Recheck the target. A fresh Defender record can explain a reported quarantine/removal; disappearance alone never becomes an invented quarantine. Changed bytes invalidate a conclusion about the current file.

Correlation is by path/time, not cryptographic attribution of Defender records to bytes or proof our request caused the detection. Real-time protection or another scan may produce it. Hash/identity checks reduce races but cannot eliminate every replacement race between separate tools.

Successful action requires Defender's success flag, a documented cleaned/quarantined/removed/blocked status, and zero outstanding-action bits. Other detections direct users to Windows Security. IronShield performs no second automatic quarantine. Separate manual quarantine is blocked during a combined check and explains when an earlier selected file is no longer present.

The absence wording is **“Defender scan command completed; no new matching detection was reported at the time of this check.”** A completed command and empty history do not prove every byte was inspected: exclusions, policy, format limits and delayed records still matter. No result promises safety. Inactive Defender, denied permissions, malformed responses, missing completion, history failures and timeouts remain incomplete outcomes. Real-time protection being off is displayed even if a custom scan works.

This first version does not provide bulk combined checks, configure Defender, install a service, require Defender for Endpoint cloud services, or turn IronShield heuristic warnings into Defender verdicts. It does not silently elevate; access failures direct users to Windows Security or an administrator-launched session.

## Cancellation, policy and storage

The cooperative deadline is the lesser of five minutes and the managed scan maximum. Cancellation stops IronShield and its waiting PowerShell client; Defender may continue independently. The cancellation UI/result explain this. Closing the app sets cancellation, but process exit can prevent saving the final report.

Audit mode and remediation-disabled policies block the Defender request because a normal scan may remediate threats. The CLI still produces static analysis with `policy_blocked`; the GUI button is disabled. Root and archive-time policies apply. Protection settings are unchanged.

Reports live in the IronShield data directory under `joint-checks/<id>.json`, with `latest.json` for reopening. They contain findings and matching detection metadata, not sample bytes. Later saves prune expired generated reports under `detailed_evidence_retention_days`; the UI refuses expired latest reports. Combined checks have their own history and do not count as broad device-health scans or add dashboard protection credit.

## Verification

The live source check used only `build/defender-joint/ordinary.txt`, a harmless text file created for verification. Defender completed the custom-scan command, no fresh matching detection was reported, and the hash stayed unchanged. Evidence: `validation/defender-joint/live-source.json`. The host reported real-time protection off before and after; IronShield did not change it.

Controlled tests cover detections/actions, changed or missing targets, history freshness, permission/policy failures, cancellation, timeouts, command injection, and report retention using test doubles and harmless temporary files. No malware or EICAR was used; DNO was not accessed. Simulated remediation tests establish application behaviour, not live malware detection efficacy.

UI evidence: `validation/defender-joint/widget-smoke.txt`. The pre-edit source and previous preview are retained as `validation/defender-joint/source-before.zip` and `package-before/`. The established frozen evaluation suite is unchanged.

Final verification: **442 unit tests pass**, including 41 new combined-check tests; the full release gate passes with the existing development and legacy scanner fixtures. Both rebuilt `IronShield.exe` and `IronShieldCLI.exe` completed the harmless live custom scan and independently refused Defender requests under audit policy (`validation/defender-joint/package-smoke.json`). Their static findings matched source. The previous ten-fixture script-analysis package smoke also passes for both entry points. The combined result window was inspected at 850×620, and its controls, source sections, protection-state warning, cancellation reset, and saved-result reopening were verified.

The unsigned preview remains at `dist/scanner-accuracy/IronShield/`. Release integrity was regenerated and validated after this guide was included. Live malware remediation and every possible standard-user/managed Windows configuration have not been tested; those paths use controlled regression fixtures and explicit incomplete states.

## Microsoft interfaces

- [Start-MpScan](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan?view=windowsserver2025-ps): path-specific custom scans.
- [Get-MpThreatDetection](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpthreatdetection?view=windowsserver2025-ps): active and past detections.
- [MSFT_MpThreatDetection](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpthreatdetection): record identity, timestamps, resources, success flags, threat statuses and outstanding actions.
