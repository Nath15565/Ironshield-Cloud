# USN Change Journal Checkpointing

IronShield uses the existing NTFS update sequence number (USN) Change Journal as a read-only source of local file-change evidence. It records a cursor at one point in time, later reads a bounded delta, and converts supported records into the evidence ledger and investigation timeline.

IronShield does not create, enable, resize, disable, or delete a journal. It never requests elevation automatically.

## Why checkpoint identity matters

Each checkpoint preserves:

- drive-letter volume;
- unsigned 64-bit journal identifier;
- next USN cursor;
- first and lowest valid USNs;
- maximum USN and journal sizing metadata;
- checkpoint time, status, and warnings.

Microsoft documents the journal identifier as an integrity check. A journal can be restamped or recreated, and records older than the current retained range can disappear. IronShield therefore returns `Reset required` when the journal ID changes, the cursor moves backwards, or the saved cursor is below the current readable range. It does not silently advance over an evidence gap.

References: [USN_JOURNAL_DATA_V0](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_journal_data_v0), [using the journal identifier](https://learn.microsoft.com/en-us/windows/win32/fileio/using-the-change-journal-identifier), and [READ_USN_JOURNAL_DATA_V0](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-read_usn_journal_data_v0).

## Bounded read behavior

The desktop workflow defaults to:

- 1,000 records as a soft batch target;
- eight `FSCTL_READ_USN_JOURNAL` calls;
- a 64 KiB output buffer per call;
- a 256 KiB hard maximum configurable buffer;
- a snapshot end cursor captured before reading;
- reason filtering that omits close-only noise.

Every returned buffer is parsed completely before its next cursor is saved. If a record is truncated, structurally invalid, or an unsupported record version is encountered, the checkpoint stays at the previous safe cursor. A partial result can be resumed later.

The live adapter currently supports drive-letter NTFS volumes and `USN_RECORD_V2`. Microsoft describes the V2 binary layout and requires version-aware parsing: [USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) and [walking a buffer of change records](https://learn.microsoft.com/en-us/windows/win32/fileio/walking-a-buffer-of-change-journal-records).

## Normalized file-change evidence

`UsnChangeRecord` preserves:

- USN and timestamp;
- file and parent reference numbers;
- file name and resolved path when available;
- reason bitmask and normalized reason names;
- create, delete, rename-from, rename-to, content-change, metadata-change, or permission-change classification;
- directory/file attributes, parse confidence, raw reference, and warnings.

USN changes always have a zero suspicion score by themselves. A change is a review prompt, not a malware finding.

For current files, IronShield can attempt metadata-only path resolution with `OpenFileById`. Deleted files and old rename-name records normally cannot be resolved this way. Failed path resolution lowers confidence and preserves the file name plus file-reference context instead of inventing a path.

## Defender correlation

If a resolved USN path exactly matches a Defender process or target path, the evidence graph creates a transparent strong path link. When timestamps are within 15 minutes, the relationship is labeled as a nearby file change.

The link does not claim that the Defender-named process caused the file change. USN records do not contain initiating process or user identity.

## Desktop workflow

1. Open Baselines.
2. Select **Checkpoint Volume** and enter a drive such as `C:`.
3. Windows may require IronShield to have been started explicitly as an administrator. Permission limits are shown without an elevation attempt.
4. After the activity window being investigated, select the saved checkpoint and choose **Read File Changes**.
5. Review normalized changes in Baselines, Investigations, related evidence, or an exported report.
6. If the result is partial, run another bounded read. If it says `Reset required`, record the evidence gap and create a new checkpoint.

## Fixtures and tests

Sanitized JSON fixtures under `tests/fixtures/usn_journal` cover a normal delta, missing fields, journal replacement, and malformed JSON. Pure binary-parser tests construct inert V2 record buffers in memory; they do not write to NTFS or require administrator access.

Run focused tests:

```powershell
python -m unittest tests.test_usn_journal tests.test_correlation_search tests.test_reports tests.test_workspace
```

Run the complete release gate:

```powershell
python .\scripts\release_gate.py
```

## Limitations and next feature

- Journal retention can remove changes before IronShield reads them.
- A checkpoint proves continuity only for the same journal identity and readable range.
- Full path resolution is best effort and describes the current object path, so old rename names and deleted paths remain name/reference-only evidence.
- ReFS and USN V3/V4 records are not handled in this first pass.
- Windows documents administrator membership as required for change-journal operations.
- USN evidence provides no process or user attribution and does not replace endpoint telemetry.

Download Origin Chain analysis is now implemented using local Zone.Identifier metadata, path context, archive ancestry, and exact-path file-change correlation. The recommended next feature is a read-only Execution Evidence Chain using fixture-first Prefetch and Amcache context while avoiding claims that inventory or execution evidence proves malware.
