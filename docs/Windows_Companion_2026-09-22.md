# Windows Companion

Open **Windows Companion** from Dashboard or Scan → Files. The separate preview is
`dist/windows-companion/IronShield/IronShield.exe`.

## Windows evidence

Refresh Windows Evidence runs fixed, read-only Windows queries. It never starts a
scan, changes a protection setting, launches a discovered program, or enables
logging. Each provider reports its own coverage. Opening the panel displays the
last retained observation with its timestamp; refresh explicitly for current data.

- Defender activity: selected scan, detection, action, update, and protection
  lifecycle events from the previous seven days, limited to the latest 500.
  Event identity, UTC time and structured fields remain visible. A recorded action
  is not a blanket declaration that a threat is resolved; an empty log is not a
  clean verdict. Existing ASR/CFA/Network Protection events remain in Behavior.
- Firewall: up to 2,000 rules from Windows' ActiveStore, with application, service,
  direction, action, enabled state, profiles, ports, addresses and policy source.
  An allow rule does not establish internet reachability or override all other policy.
- Scheduled tasks: up to 2,000 tasks visible to the current account, including
  executable and COM actions, trigger types, enabled state and principal.
- Services: up to 2,000 Win32_Service entries with start mode, account, command,
  current state and PID. Complements the older suspicious service-registry audit.
- LSA: structured Microsoft-Windows-Wininit event 12, level 4, within the current
  boot. This can confirm protected startup even when saved registry intent differs.
  Missing, stale, malformed or inaccessible evidence never means protection is Off.
  The Security Posture collector uses the same evidence verification.

Snapshots are stored under the existing application-data root in windows-companion.
The configured detailed-evidence retention period applies. Inventory changes are
compared only between consecutive fully collected observations. Runtime service
PID/state and task running state are excluded from configuration differences;
task enabled state remains included. First observations and partial collections
do not generate removal claims. New/changed entries are context, not malware verdicts.
Changes list the affected identities; snapshots retain their full reported details.

Exports honor the existing redaction policy. Raw service commands, task arguments
and command-line Defender resources are removed from sanitized copies. Local
evidence retains the original fields. Exports still contain paths and account names;
they are not anonymous. This panel's snapshots do not independently add malware
scores or duplicate the existing triage queue.

## Defender controls

Quick Scan, Full Scan, Update Defender and Offline Scan invoke fixed Microsoft
Defender commands under the current user's permissions. Windows retains its
normal remediation and cloud/sample-submission settings. IronShield does not add
exclusions, disable protection, or implement a second quarantine operation here.

Audit/remediation-blocked policies disable these operations. Global scans are also
blocked when managed policy restricts allowed scan roots. Offline Scan requires an
explicit restart confirmation. Save work first and have any encryption recovery key
available. No automatic elevation is attempted.

Successful command return is an acknowledgement, not a clean verdict. Refresh
Windows Evidence or open Windows Security for reported results. Stop Waiting or a
timeout ends IronShield's wait; Windows may continue a requested operation. Request
and return status are logged through IronShield's existing operational logging.

## CLI

```
IronShieldCLI.exe windows collect --json
IronShieldCLI.exe windows latest --json
IronShieldCLI.exe windows quick --json
IronShieldCLI.exe windows full --json
IronShieldCLI.exe windows update --json
IronShieldCLI.exe windows offline --confirm-restart --json
```

The final command requests a restart. Collection exit code 10 denotes limited
providers; operation exit code 6 denotes a blocked, failed or unverified operation.
No broad or offline scans were run during development validation. Commands were
verified with injected responses, policy refusal checks and real widgets; actual
scan/update/reboot execution remains to be exercised deliberately by the user.

## Sources

- [Microsoft Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- [Defender commands](https://learn.microsoft.com/en-us/powershell/module/defender/)
- [Active firewall rules](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule)
- [Scheduled tasks](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask)
- [Windows services](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service)
- [LSA protected-startup evidence](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
