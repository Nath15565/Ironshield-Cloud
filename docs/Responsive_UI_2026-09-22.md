# Responsive interface preview

Run `dist/responsive-ui/IronShield/IronShield.exe`. Close the previous window and
open this executable to use the fix. Normal previews share the existing application
data; the older executables remain in their separate folders.

## Cause and correction

A repeated Windows posture collection triggered a full evidence relationship
rebuild and workspace save on Tk's interface thread. With the locally saved
history, profiling observed 1,549,680 pair comparisons and an approximately
70-second gap in interface callbacks. Profiling adds overhead, so this is a
diagnostic measurement, not an estimate of every user's pause.

Posture projection and persistence now run on the collection worker using a
separate workspace instance. Only the saved additions are published to the UI;
review decisions and other user edits are preserved. Relationship updates compare
pairs involving the refreshed posture evidence, retaining unaffected links. The
merge baseline advances for published additions so subsequent user edits save
normally. Authoritative posture snapshots survive a workspace projection failure.

History integrity validation and snapshot loading also run in a worker, with
repeated refresh requests coalesced. Integrity failures still produce warnings;
validation is not bypassed. The event queue yields between bounded batches, and
section tabs are reused instead of destroyed and rebuilt on every menu switch.

## Verification and limits

The release gate passes 535 tests, including incremental/full correlation parity,
bounded pair comparisons, review-edit persistence and corrupt-store preservation.
Actual Tk checks keep navigating while projection and history workers are
deliberately blocked, and exercise publication, refresh coalescing and failure
recovery. A separate live run uses a private copy of the existing history and
read-only Windows collections. Measurements are in
`validation/responsive-ui-2026-09-22/`.

This fixes the automatic posture refresh and menu paths. It is not a guarantee
that every export or manually initiated investigation with arbitrarily large
history is nonblocking. The workspace still uses a whole-file JSON ledger;
large-history persistence consumes background CPU and disk time. Scanner rules,
Windows protection settings and VirusTotal integration are unchanged.
