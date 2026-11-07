# Evidence identity and event deduplication

Run the preview at `dist/evidence-identity/IronShield/IronShield.exe`.
The CLI is in the same folder. This preview includes the prior scan-performance
and responsive-interface work.

## What changed

- File observations retain both their path and content hash. Two identical files
  at different paths no longer overwrite each other's evidence in a scan.
  Valid SHA-256 matches identify shared content; a shared path remains context.
  Different hashes observed at one path are explicitly linked as changed content.
- Process snapshots include the host and UTC creation time when Windows supplies
  them. Parent attribution requires a matching process instance, using host plus
  a Sysmon process GUID or host plus PID and creation time. Snapshot parent rules
  skip missing creation times and reject parents created after the child.
- Sysmon and Security 4688 subject-process fields are normalized separately from
  the event-writing process. XML fields take precedence over rendered message
  fields. A log writer's PID is not attributed to the observed program.
- Complete Windows event identities use host, channel, provider, event ID, record
  ID and event timestamp. Timestamps retain Windows' seven-digit precision and
  include time to distinguish record IDs reused after a log clear.
- Re-reading a fully identified event reuses one evidence and triage record,
  preserving review/case references and listing the collection runs that saw it.
  Per-run summaries distinguish raw event observations from unique events. Run
  filters, case exports and retention account for all associated runs.
- Incomplete events do not deduplicate across runs. Within a run, their payload
  contributes to observation identity so different records with identical display
  labels do not collapse. Parser fingerprints alone are not a cross-run identity.
- Network snapshot identities include the local socket endpoint, preventing two
  sockets from the same process to the same destination from overwriting each other.
- Command links require a complete extracted path; a basename or `.exe` prefix
  inside a longer filename is insufficient. Generic subject and process-name
  matches no longer generate relationships.
- Correlation uses indexed candidate references and incremental updates. Existing
  relationships from the old rules are rebuilt on the next correlation pass;
  both collection and posture workers publish removed/changed links to the UI.

## Existing history and limits

Saved evidence IDs are reused when a complete identity can be recovered, including
from retained event XML. Existing case references, triage notes and explicitly
associated reviews are preserved. Retention-redacted raw details are not restored
by re-observation. Already-existing duplicate historical rows are not deleted or
combined automatically; this avoids rewriting prior case references or conflicting
review decisions. Lost evidence from older path/hash collisions cannot be recreated.

Source availability is unchanged: no Sysmon installation, auditing configuration,
new background service or Windows protection change is performed. Creation times
may be unavailable, and event logs may be missing or incomplete. These gaps do not
establish that execution did not occur. Equal paths are not equal process instances,
and multiple relationships are not independent votes that a file is malicious.

## Validation

- 563 tests passed, including 19 new regressions covering identity, event replay,
  legacy reviews, background publication, record-ID reuse, XML process attribution,
  file copies, socket identity and correlation candidate bounds.
- The configured release gate passed, including compilation, the test suite,
  configured clean/false-positive checks and scanner evaluation checks.
- A harmless 500-file scan in real Tk against a private copy of the 3,000-record
  workspace displayed all results with no callback errors. Inspection took 1.443
  seconds; end-to-end completion took 11.631 seconds. Seventeen navigation changes
  completed, with a maximum navigation callback of 0.501 seconds and a maximum
  heartbeat gap of 0.938 seconds. This is one local run, not a latency guarantee.
- Live read-only validation confirmed Windows supplies the current process's
  creation time and host in the collector's requested shape.
- Both packaged entry points passed a harmless scan; the GUI opened and closed
  normally with isolated app data. Twenty-five identity/correlation/evidence tests
  also passed against IronShield modules extracted from the GUI executable, and
  seven shared evidence/correlation tests passed against the CLI's modules. These
  archive-code tests run under the source Python runtime; the actual executable
  checks are the separate startup and scan smoke tests. The CLI does not include
  the GUI's live process/behavior collectors.

Validation artifacts are in `validation/evidence-identity-2026-09-22`.
These checks validate identity and bookkeeping, not real-malware detection recall.
