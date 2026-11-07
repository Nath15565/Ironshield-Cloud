# IronShield security review workflow

## Current local checkout

This checkout has no Git metadata or connected pull request. Run `python scripts/release_gate.py` after security-sensitive source changes. The gate compiles the source, runs unit tests, checks known-clean files and false-positive fixtures, and compares labeled scanner cases, including the Office size-boundary suite. A passing gate checks known regressions; it is not a repository security scan or a signed-release approval.

For a new security finding, record the affected source path and trust boundary, reproduce it with synthetic data, add a regression that fails before the fix, review the candidate patch for bypasses and normal-use regressions, then rerun the gate. Keep the finding and evidence private under `SECURITY.md`. Confirm packaged behavior separately when the change affects the release bundle or installer.

## Connected repository, when available

Once IronShield is placed in a private Git repository with an authorized Codex Security connection, review each security-sensitive pull request before merge. Scope the review to the diff and relevant callers, inspect the reported attack paths and evidence, and run the local release gate on the proposed revision. Periodically run a Standard repository scan, compare its coverage and findings with the preceding scan, and triage findings against current source. Keep the threat model and `SECURITY.md` current. Do not treat a clean or partial scan as proof of safety.

The current `E:\IronShield` directory is not a Git checkout, so pull-request review and commit monitoring cannot be enabled here yet. Signing, package install, upgrade, rollback, and two-device pilot gates remain separate release tasks described in `docs/Workplace_Pilot_Runbook.md`.
