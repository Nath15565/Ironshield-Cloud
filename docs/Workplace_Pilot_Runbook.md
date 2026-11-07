# IronShield Workplace Pilot Runbook

## Status and safety boundary

The optional combined file check introduced in the September 20 preview requests a Defender scan with normal threat actions. It is disabled by the pilot's audit/remediation policy. Static-only scan commands remain available; no pilot protection settings or permissions are relaxed by this feature.

IronShield 0.4.0 is approved only as a companion investigation tool during this pilot. Microsoft Defender Antivirus must remain active with real-time protection enabled. IronShield must not be registered as the Windows primary antivirus provider, and the pilot policy disables quarantine, restore, deletion, and allowlist changes. Security Posture Monitoring and the Personal Security Control Center are read-only and record protection state without changing Windows policy.

The pilot collects local metadata: hashes, paths, rule evidence, scores, provider status, event metadata, and analyst outcomes. Support bundles exclude workspace evidence, quarantined files, the scan cache, and file contents.

On first launch, users see a short workplace onboarding. The persistent health banner must show audit mode, managed policy, Defender status, storage health, and the last check time. Package signing remains a deployment gate and is not shown in the desktop UI. The primary workspace groups are Dashboard, Scan, Review, Protection, Investigate, and Reports. Policy-blocked remediation controls remain visible but disabled with an explanation.

## Release preparation

1. Obtain an organizational code-signing certificate whose trust chain is deployed to the pilot devices.
2. Build and sign the bundle from a controlled build host:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows.ps1 `
     -SigningThumbprint "CERTIFICATE_THUMBPRINT" -RequireSigning
   ```

3. Run the code and package gates:

   ```powershell
   python .\scripts\release_gate.py --require-package --require-package-signature
   ```

   Record the SHA-256 of `dist\IronShield\release-manifest.json` from this approved, signed build. Keep that exact hash in the trusted Intune install command. A replacement bundle requires a new reviewed hash.

4. Archive the entire `dist\IronShield` folder, `release-manifest.json`, SBOM, build information, release-gate output, certificate identity, and package hash.
5. Place `deployment\intune` (including `Test-IronShieldBundle.ps1`), the signed bundle, and the pilot policy in the Intune Win32 source directory. Package that directory with the Microsoft Win32 Content Prep Tool.

## Intune configuration

- Install command:

  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deployment\intune\Install-IronShield.ps1 -SourceBundle .\dist\IronShield -ExpectedManifestSha256 "APPROVED_RELEASE_MANIFEST_SHA256"
  ```

- Uninstall command:

  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ProgramFiles%\IronShield\Uninstall-IronShield.ps1"
  ```

- Detection script: `deployment\intune\Detect-IronShield.ps1` with the required version set to `0.4.0`.
- Install behavior: System.
- Restart behavior: no forced restart.
- Initial assignment: two IT-owned Windows 11 endpoints only.

The installer rejects an invalid Authenticode signature or any bundle file that differs from the approved release manifest. It verifies the source and the protected staged copy before running the staged CLI, preserves the previous installation as `%ProgramFiles%\IronShield.rollback`, installs the managed policy under `%ProgramData%\IronShield`, and applies read-only access for standard users. Run `Rollback-IronShield.ps1 -ExpectedManifestSha256 "PREVIOUS_APPROVED_RELEASE_MANIFEST_SHA256"` locally or through Intune, with the hash archived for the previous signed release, to verify and restore that version before its health check. For a legacy backup whose manifest predates inclusion of `Uninstall-IronShield.ps1`, also pass `-LegacyUninstallerSha256 "APPROVED_INSTALLED_UNINSTALLER_SHA256"` from the archived deployment package. The rollback refuses that legacy extra file without its exact approved hash.

## Endpoint checks

Run under the same elevated management context used by Intune:

```powershell
& "$env:ProgramFiles\IronShield\IronShieldCLI.exe" health --json
```

Healthy managed output requires:

- `schema` equals `ironshield.endpoint-status.v1`.
- `healthy` is `true`.
- Policy is `workplace-pilot-1` in `audit` mode.
- Defender reports active antivirus and real-time protection.
- The packaged executable has a valid Authenticode signature.
- Workspace storage is valid and writable.

Run the weekly user-context scan with:

```powershell
& "$env:ProgramFiles\IronShield\IronShieldCLI.exe" scan "$env:USERPROFILE\Downloads" --profile workplace-pilot --json
```

Exit codes are `0` for a completed command, `2` for unhealthy status, `3` for invalid managed policy, `4` for invalid or disallowed scan paths, `5` for scan failure, and `6` for a timed-out/cancelled scan. Findings do not change the process exit code.

## Pilot rings and stop conditions

1. Ring 0: two IT-owned endpoints for seven days.
2. Ring 1: add 3–8 representative Windows 11 endpoints only after Ring 0 has no stop event.
3. Continue for 30 consecutive days and classify every Medium-or-higher finding.

Immediately stop assignment and run the uninstall or rollback workflow for any Defender state change, data-loss event, repeat crash, failed uninstall, unexplained High/Critical false positive, standard-user policy bypass, idle CPU sustained above 5%, or scan CPU sustained above 35% for more than five minutes.

Export metadata-only diagnostics with:

```powershell
& "$env:ProgramFiles\IronShield\IronShieldCLI.exe" export-support-bundle C:\Support\IronShield-Support.zip
```

## Graduation evidence

Create a workplace corpus report from at least 10,000 approved files and populate `validation\pilot-metrics.json` from the supplied example. Then run:

```powershell
python .\scripts\evaluate_pilot_readiness.py `
  .\validation\workplace-clean-corpus-report.json `
  .\validation\pilot-metrics.json
```

The gate requires zero High/Critical clean-corpus false positives, a Medium false-positive rate below 0.5%, 30 pilot days, at least five endpoints, at least 98% health-check success, successful upgrade and rollback on every device, and zero listed safety events.

Passing this gate authorizes consideration of the separate primary-antivirus engineering program. It does not authorize disabling Defender or registering IronShield with Windows Security Center.

## Primary-antivirus boundary

Primary-antivirus work requires a protected Windows service, native on-access interception/minifilter expertise, signed and rollback-safe engine/rules updates, tamper protection, HVCI/Secure Boot compatibility, independent security review, controlled malware efficacy testing, and formal risk-owner approval. The current Tkinter application and folder watcher are not a primary real-time protection boundary.
