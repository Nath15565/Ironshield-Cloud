# Reliability and evidence integrity — 2026-09-20

This pass implements the ten reproducible findings in `validation/project-review-2026-09-20/REVIEW.md`. VirusTotal remains deferred.

| Review | Change |
| --- | --- |
| R1 Quarantine | Compare current contents with the inspected hash; use a stable Windows handle; journal before removing a source; verify copies; constrain each vault path to its assigned record. Restore verifies the vault copy and publishes without overwriting unless explicitly requested. Preserve Windows named streams, including Zone.Identifier. |
| R2 File identity | Hold a Windows read handle that prevents replacement/writes during inspection. Verify identity before publishing/cache insertion. Cache and signature memo reuse require matching content hashes; scanner cache version 12. |
| R3 Output overwrites | Reject reports targeting scan inputs, hard-link aliases, links/reparse points, or internal application data. The dedicated application reports directory remains an export destination. |
| R4 Workspace history | OS-backed writer lock plus three-way merge preserves independent updates. Conflicting edits fail visibly. Unreadable/malformed history is preserved with a recovery backup where possible; writes and health conclusions are blocked until recovery. |
| R5 Scan coverage | Store completed, partial, unreadable, and unknown inspection counts, including archive members. Empty, cancelled, partial, unreadable, or unknown-coverage scans do not earn broad-scan freshness credit. |
| R6 Collection failures | Process and startup collections carry provider outcomes. Failed process providers, fallback data, inaccessible registry locations, and unrecognized provider errors remain limited coverage. |
| R7 Policy | Pass managed limits into the desktop scanner; apply cooperative scan deadlines inside the scanner. Recheck each target and prune forbidden/reparse directories before traversal. Watcher roots follow the same policy. |
| R8 Exports | Default JSON, Markdown, HTML, case, and combined-result exports redact raw command/event text and recognized secret fields/arguments/URL query data. Local evidence remains intact. Desktop and CLI use the effective export policy. Support diagnostics are always sanitized. |
| R9 Watcher lifecycle | Give each worker its own stop event, pass cancellation into scanning, refuse restart until the old worker exits, and use a separate desktop scanner instance. |
| R10 Abandoned locks | OS-held locks release when a process exits. A leftover lock filename no longer permanently blocks combined-result saves. |

## Recovery and operational behavior

- A failed quarantine operation may leave both the original and a journaled vault copy. A **Recovery needed** record remains visible; verify its preflight before restoring. IronShield does not automatically remove either copy during recovery.
- A crash after restore/delete but before the final metadata write is reconciled from the journal and current files. Recovery never treats a hash mismatch as a successful restore.
- Quarantine preserves named streams up to a combined 16 MiB; oversized or unreadable streams stop removal and retain the original. Restore requires a destination filesystem that can preserve those streams. The safe copy transaction is not a forensic image: filesystem timestamps, original ACLs, and hard-link topology are not preserved.
- Workspace conflicts retain the on-disk history and reject the conflicting save. Reload saved history before retrying the edit. A `.recovery-<id>.bak` is a preservation copy, not an automatically selected repair. Keep the original and backup until recovery is complete.
- Broad-scan freshness is deliberately conservative. A readable archive with a password or inspection limit is still incomplete coverage. Existing legacy results retain their historical metadata; newly collected results use the stricter rule.
- Redaction is a shareable-copy safeguard, not anonymization. File paths, ordinary notes, and unrecognized secrets may remain. Explicitly disabling `redact_sensitive_exports` retains raw export evidence; support diagnostics stay redacted.
- Scan deadlines remain cooperative. Blocking operating-system/provider calls and in-process parser work are not a hard sandbox or a guaranteed instant stop. File read locking prioritizes consistent evidence; applications may briefly be unable to rewrite a file under inspection.

## Validation

The full release gate passes with **500 unit tests**, including **29 new reliability regression tests**. The ten inert scanner fixtures match source and both packaged entry points. Harmless live Defender checks, refresh, audit-mode refresh/refusal, and original-report preservation pass in both entry points. A signed Windows reference also verifies successfully under stable read locks. Real-time protection is On; effective exclusions remain unverified in the unelevated session.

Current verification and packaged checks are recorded in `validation/reliability-2026-09-20/`. The regression suite includes stale-file quarantine/cache failures, interrupted metadata writes, named-stream preservation, real Windows junction pruning, simultaneous workspace writer processes, output aliases, provider failure coverage, redacted report formats, watcher cancellation/restart, and process-exit lock recovery.

These are reliability tests using owned harmless files and simulated failures. They do not establish real malware/RAT recall, parser isolation, protection against a hostile process already controlling the same account, or signed deployment readiness. Preview builds remain unsigned. Defender retains its own protection and remediation behavior.
