# Secure Boot and LSA reporting correction

## Confirmed Secure Boot bug

On this machine the previous Secure Boot PowerShell query returned process exit code **0**, JSON `SecureBootEnabled: false`, and an error stream containing **UnauthorizedAccessException / Access was denied**. The script continued after the failed command and converted its missing output into a false boolean. IronShield accepted the exit code and JSON while ignoring the error stream. Windows' recorded `UEFISecureBootEnabled` value was **1**.

The correction:

- Every allowlisted posture PowerShell script runs inside a terminating-error guard. Output accompanied by an error stream is rejected even when the process exit code is zero.
- Secure Boot output must be an actual boolean. Missing output cannot become false.
- If direct firmware querying is permission-limited, use the fixed, read-only Windows registry boot-state query. Accept only a present DWORD of exactly 0 or 1; missing, denied, or malformed data remains unverified.
- Record the fallback source, basis, and original permission limitation. A successful direct firmware response takes precedence.

Microsoft's inventory sample documents this same registry fallback: [Secure Boot inventory sample](https://support.microsoft.com/en-us/servicing/os/windows/2025/11/sample-secure-boot-inventory-data-collection-script). That page now points to newer device-shipped rollout examples; it is cited here for the fallback semantics, not as a recommended deployment script.

## LSA, HVCI, and VBS

Both observed LSA registry preferences (`RunAsPPL` and `RunAsPPLBoot`) were zero. No matching Wininit protected-LSASS event was found for the current boot. This is **not sufficient evidence to establish that LSA is currently unprotected**. IronShield previously fabricated `running: false` from an Off preference; that inference is removed. Off configuration is retained as context, runtime stays unknown, and the personal security score does not treat it as a verified runtime failure. Runtime On was not established in this investigation.

HVCI is Memory Integrity, not a separate second protection. The current Device Guard response and registry both report it Off, agreeing with the user's description. VBS is separate: Windows reports it configured but not running. These states were not changed. See [Microsoft's Memory Integrity description](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement) and [LSA protection configuration and verification](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection).

## Verification and use

Regression coverage includes the exact zero-exit/error-plus-false failure, other collectors emitting errors alongside JSON, valid/invalid/missing registry fallbacks, direct-query precedence, and LSA configuration versus runtime/health scoring. Live source and packaged checks use read-only Windows queries; no protection setting is modified. Results are in `validation/posture-correction-2026-09-20/`.

The currently open executable is left untouched. The corrected preview is built separately at `dist/posture-correction/IronShield/`. Close the older copy before opening the corrected one and refreshing Security Posture. Historical snapshots retain their original observations; an old false Disabled entry is not proof that Secure Boot was ever actually off. Preview builds remain unsigned.
