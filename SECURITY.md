# Security Policy

## Supported versions

Only the latest signed workplace-pilot release is supported. Pilot endpoints must remain on Microsoft Defender Antivirus with real-time protection enabled.

## Reporting a vulnerability

Do not include suspicious files, credentials, PowerShell script contents, workplace paths, or employee data in an initial report. Provide the IronShield version, affected component, reproducible steps using synthetic data, security impact, and the metadata-only support bundle when safe.

Report privately to the workplace security owner and product maintainer. They must acknowledge a Critical report within one business day and other reports within three business days, assign an owner, preserve evidence, assess pilot exposure, and decide whether Intune assignment must be stopped.

## Release response

For a confirmed vulnerability:

1. Stop affected deployment rings and preserve package hashes and local metadata.
2. Disable the affected IronShield feature through managed policy or uninstall the package; do not disable Microsoft Defender.
3. Develop a regression test and corrected signed build.
4. Run unit, corpus, integrity, signature, install, upgrade, and rollback gates.
5. Redeploy to the two-device IT ring before broader pilot reassignment.
6. Document affected versions, impact, mitigation, and resolution without exposing workplace-sensitive evidence.

IronShield must never download or execute submitted samples as part of this process.
