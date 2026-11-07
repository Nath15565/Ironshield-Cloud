# Download Origin Chain Analysis

IronShield's Download Origin provider turns local Windows attachment metadata and archive relationships into explainable provenance evidence. It answers a bounded question: what local clues describe where this file came from and what should be reviewed next?

It does not contact recorded URLs, query browser accounts, execute files, extract archives to disk, change attachment policy, remove Mark-of-the-Web metadata, or claim that an origin proves malware.

## Evidence sources

The fixture-first parser supports the text fields commonly found in a `Zone.Identifier` stream:

- `ZoneId` and its normalized Windows URL-zone name;
- `HostUrl`, reduced to a sanitized URL and source host;
- `ReferrerUrl`, reduced to a sanitized URL and referrer host;
- `LastWriterPackageFamilyName`, when a Windows app recorded it;
- unknown field names, without retaining their values.

Microsoft specifies `Zone.Identifier` as a named stream containing a `[ZoneTransfer]` section and `ZoneId`. Windows attachment APIs also use source and referrer context to determine attachment zones, including indirect inheritance for container files.

References: [Zone.Identifier stream format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8), [IAttachmentExecute::SetSource](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iattachmentexecute-setsource), [IAttachmentExecute::SetReferrer](https://learn.microsoft.com/en-us/windows/win32/api/shobjidl_core/nf-shobjidl_core-iattachmentexecute-setreferrer), and [IZoneIdentifier2](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/mt243886%28v%3Dvs.85%29).

## Normalized model

`DownloadOriginChain` preserves:

- file or virtual archive-member path;
- analysis time and provider source;
- zone ID and normalized zone name;
- sanitized source/referrer URLs and hosts;
- last-writer package family, when available;
- current storage context such as Downloads, Desktop, temporary folder, or browser cache;
- ordered archive ancestors;
- explicit chain links, confidence, low/informational score, parse warnings, and normalized raw reference.

`DownloadOriginLink` describes each provenance step: zone metadata, source URL, referrer URL, last writer, storage context, or parent archive. These links are evidence explanations, not causal assertions.

## Privacy and safety

Before origin metadata reaches a model, workspace, UI, or report, IronShield removes:

- URL usernames and passwords;
- query strings;
- fragments;
- values of unknown private fields.

Only `http`, `https`, `ftp`, and `file` URLs are normalized. Unsupported schemes are reduced to a scheme label with the rest redacted. The provider uses `urllib.parse` only for local string parsing and contains no network client.

Live collection opens `<path>:Zone.Identifier` in binary read-only mode. It does not require administrator privileges when the current user can read the file and stream. Missing streams and permission limits are normal provider outcomes rather than scan failures. Fixture parsing works on every platform.

## Archive ancestry

When a scanned ZIP or TAR has origin metadata, suspicious virtual members surfaced by the existing bounded archive inspector inherit an explicit contextual chain. For example:

```text
C:\Users\Example\Downloads\utility.zip
  -> C:\Users\Example\Downloads\utility.zip!/tools/run.ps1
```

The child record states that the origin came from the container. It does not claim the member was extracted or executed. IronShield still never extracts archive members to disk during analysis.

## Timeline and correlation

Each chain becomes a `DownloadOrigin` evidence item in the durable workspace and investigation timeline. Related-evidence rules add transparent links when:

- a scan/file record references the same normalized path;
- a USN record references the same normalized path;
- an archive-member chain names another file record as its parent archive.

An exact USN path connects provenance with file-system activity, but it does not identify the downloader, initiating process, user, or cause of the change. Source hosts are not used for broad pairwise correlation because a shared host alone would create noisy associations.

## Scoring and reports

Origin remains conservative context:

- Internet zone: Low origin evidence, score 10;
- Restricted Sites zone: Low origin evidence, score 15;
- Local Machine, Intranet, Trusted Sites, missing zone, or unknown zone: informational/Clean origin evidence;
- the scanner's existing `internet_downloaded` reason remains 20 points and stays below automatic triage by itself.

HTML, Markdown, and JSON reports include a dedicated **Download Origin Chains** section with zone, hosts, path context, archive ancestry, confidence, warnings, privacy behavior, and limitations. Recorded URLs are never contacted.

## Fixtures and tests

Sanitized fixtures are under `tests/fixtures/download_origin`. They use reserved `example.test` hosts and cover Internet, Restricted Sites, missing zone, malformed input, private unknown fields, and URL privacy redaction.

Run the focused tests:

```powershell
python -m unittest tests.test_download_origin -v
```

Run the complete release gate:

```powershell
python .\scripts\release_gate.py
```

## Limitations and next feature

- `Zone.Identifier` can be absent, removed, or lost when content moves across filesystems or extraction tools.
- A source/referrer value is stored metadata, not independently verified network history.
- Current path context does not identify which browser, application, or user created a file.
- Archive inheritance describes the inspected container relationship; it does not prove extraction.
- Analysis time is collection time, not download time.
- IronShield intentionally does not read browser history databases in this pass.

The recommended next feature is a read-only Execution Evidence Chain using sanitized Prefetch and Amcache-style fixtures first, then cautious local adapters. It should answer whether Windows recorded execution-related evidence for a downloaded file while preserving the distinction between execution evidence, installation inventory, and confirmed malicious behavior.
