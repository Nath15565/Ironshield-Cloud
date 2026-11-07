# Defender follow-up and Review

This pass adds follow-up to the [single-file combined check](Defender_Joint_Check_2026-09-20.md). It does not change scanner detection rules or add VirusTotal.

## Use

Open **Last Combined Check → Refresh Defender Result** to read current Defender history and protection state. It checks whether the original file is still present and unchanged, but does not request another Defender scan or rerun IronShield analysis. File reads remain subject to Windows real-time protection.

**Review** now receives clearly attributed findings: **IronShield indicators need review**, **Defender reported a threat**, or **Defender took action**. Select a linked item and choose **Open Combined Check** to reopen the latest retained report. Static indicators reuse ordinary scanner rows; Defender detections use their own stable detection IDs and have no invented numeric scanner score. These are distinct sources, even when they refer to the same file. Refresh does not duplicate their rows or erase notes and manual review decisions. A newly reported outstanding action can reopen a resolved Defender item as **Needs Follow-up**. Reported remediation is not automatically marked user-reviewed or resolved.

CLI:

```powershell
.\IronShieldCLI.exe check-file "C:\Users\Me\Downloads\example.zip" --output first.json
.\IronShieldCLI.exe refresh-check <id-from-first.json> --output refreshed.json
```

Refresh is available under audit policy because it does not request a scan. Permitted-root restrictions still apply, including when Defender has removed the file. Exit 0 means results were obtained, not that the file is safe. Incomplete refreshes or unverifiable/replaced targets return 6. Invalid IDs, expired reports, output collisions, or save failures return 4.

## What the evidence means

- A timed-out or cancelled scan remains unconfirmed even when refreshed history is empty. A scan whose command already completed can recover from a temporary results-read failure.
- Late records need the original preflight baseline and a detection/status timestamp inside the original check window. Known detection IDs can receive later action updates. Unrelated detections occurring later at the same path stay historical. This is path/time correlation, not proof of scan causality or byte-level attribution by Defender.
- Earlier detections are retained if Windows stops returning them. Failed refreshes preserve known evidence and explicitly mark current state unverified. Missing history is not resolution.
- Changed files cannot inherit earlier scan conclusions. Legacy reports without a saved identity/baseline cannot invent those guarantees during refresh.
- Original reports are preserved as `<id>.json`; updates become `<id>.r0001.json`, etc. Writes reject conflicting revisions. `latest.json` reopens the newest revision. Retention is anchored to the original report, so refreshing does not keep it indefinitely. Review and case evidence follow existing workspace retention rules. A single-file refresh does not earn broad-scan health credit or make old static evidence newly observed.

## Coverage

When supported and already running as administrator, IronShield uses Microsoft's signed, version-checked `MpCmdRun.exe -CheckExclusion -Path` to query effective path exclusions, including inherited folder exclusions. **Path not excluded** is a narrow statement; it does not prove complete inspection. **Path excluded** skips the requested Defender scan if known beforehand, while retaining IronShield analysis. A newly reported exclusion after a scan makes coverage incomplete.

Permissions, unsupported platforms, invalid signatures, and query failures produce **Coverage not verified**. Empty or hidden preference lists are never treated as proof of coverage. Protection state and real-time protection remain separately visible. IronShield does not elevate itself or change Defender settings.

Microsoft documents the command, elevation requirement, and return-code meanings in [Verify whether a file or folder is excluded](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure#verify-whether-a-file-or-folder-is-excluded-by-using-mpcmdrun).

## Verification

Live source checks used the newly created harmless `build/defender-followup/ordinary.txt`. The Defender scan command completed, refresh succeeded, no matching detection was reported, and file identity/hash remained unchanged. Defender reported real-time protection **On**. This unelevated session correctly reported that exclusions could not be verified without administrator access. No settings were changed.

Controlled tests cover delayed evidence, later unrelated detections, action updates, dropped/failed history, unconfirmed completion, changed/missing files, policy boundaries, exclusion outcomes, immutable revisions, duplicate prevention, preserved notes, and reopening for new outstanding actions. UI checks exercise refresh without a scan request, saved revision reopening, the Review link, and cancellation-state reset. The screenshot is explicitly labeled as an inert UI fixture.

Evidence is under `validation/defender-followup/`. Source and the previous preview are backed up there. Elevated exclusion responses and real threat/remediation cases are simulated; live malware detection efficacy is not measured. The frozen scanner baselines remain unchanged.

The release gate passes with **471 tests**, including **29 follow-up tests** in addition to the earlier 41 combined-check tests. Both packaged entry points passed the harmless live check, refresh, audit-mode refresh, audit scan refusal, original-report preservation, source comparison, and workspace projection checks. The existing ten-fixture packaged scanner comparison also passes. Preview: `dist/scanner-accuracy/IronShield/`; it remains unsigned. Release-manifest validation covers the rebuilt bundle and the preserved previous package.
