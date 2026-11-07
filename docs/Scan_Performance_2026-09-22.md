# Scan performance preview

Open `dist/scan-performance/IronShield/IronShield.exe`. Close the previous window
before opening the new build. Earlier executables remain in their own folders;
ordinary launches share the existing application data.

## What changed

Larger selections use up to four concurrent file inspections. Fewer than eight
targets use one worker. The CLI accepts `scan --workers 1` through `8`, with `1`
available for sequential inspection. Each worker has separate counters, a private
cache view and signature memo; the coordinator publishes findings in discovery
order, owns aggregate counts and cache writes, and bounds submitted work to the
worker count. All workers share the scan's cancellation/deadline boundary and are
joined before a scan returns. Interrupted work is not counted as inspected.

Cache writes are checkpointed after 50 accepted records or two seconds between
completed results, then flushed on completion or cancellation. A crash can lose
recent cache entries, which are inspected again next time. File locks, identity
checks, content hashes, configuration fingerprints and origin validation remain
in place. Cache persistence failure reports an error rather than a successful scan.

Scan, startup, process, behavior, watcher and USN collection completion now commits
through a private workspace on a serial background worker. Result publication
checks concurrent edits before applying changes and preserves already-saved
reviews when an older reply arrives later. Conflicts are surfaced instead of
silently overwriting state. Scan findings remain available for review if their
history commit fails. Behavior collection combines its process and behavior data
into one relationship update and save.

Ingestion compares relationships involving incoming evidence; it retains links
between unaffected historical records. No evidence category or relationship rule
was removed. Progress notifications are coalesced, and file/archive result rows
are inserted in bounded batches so navigation can run between updates.

## Observed results

On this machine, with fresh isolated caches:

| Workload | Earlier audit | Updated scanner |
|---|---:|---:|
| 500 generated ordinary text files | 9.586 s | 1.423–1.451 s with four workers |
| Eight fixed Windows executables | 3.459–5.039 s sequential | 1.103–1.128 s with four workers |

Current sequential runs with batching took 2.035–2.904 seconds for the text sample
and 3.384–4.758 seconds for the executable sample. Sequential and parallel trials
were run in both orders; hashes, scores, reasons, inspection state and signature
status matched. These local timings are not general performance guarantees.

The earlier populated-history audit took 63.937 seconds just to ingest 500 scan
results synchronously. A real Tk run against a private copy containing 3,000
existing evidence records completed inspection plus persistence and display in
24.296 seconds, including 1.206 seconds to inspect the files. Navigation continued
throughout: 36 page changes, no callback errors, all 500 results displayed, and a
largest measured heartbeat gap of 0.893 seconds. Unlike the baseline ingestion
timing, this measures the full source GUI path; it is not a like-for-like speedup
percentage.

## Verification and limits

The release gate, populated-history GUI exercise, posture UI regression and
packaged entry-point checks are recorded in
`validation/scan-performance-2026-09-22/`. New checks cover bounded concurrency,
ordered results, cache reuse/invalidation/checkpointing, cancellation, deadline
expiry, overlapping roots, persistence failure, stale replies, review edits,
atomic conflict handling and collection adapters.

The workspace still uses a whole-file JSON ledger. Saving and relationship
processing consume background CPU/disk time, and brief interface hitches remain.
Guided-check bookkeeping, manual review writes, exports, initial history loading
and other manual operations are not all asynchronous or comprehensively latency
tested. Threads primarily overlap I/O and signature-query waits; they do not
promise proportional acceleration for every CPU-heavy parser. No malware was
executed, no Defender scan was initiated, and no real-malware recall claim is made.
