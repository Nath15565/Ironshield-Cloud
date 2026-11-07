# Defender Operational Event Provider

IronShield's Defender Operational provider is a local, read-only evidence source. It normalizes selected Microsoft Defender events into `ProtectionControlEvent` records and then projects those records into the existing investigation timeline and evidence ledger.

It does not enable logging, change Defender settings, execute files, delete files, or upload event data.

## Supported events

| Event ID | Control | Mode | IronShield score | Severity |
| ---: | --- | --- | ---: | --- |
| 1121 | Attack Surface Reduction | Block | 45 | Medium |
| 1122 | Attack Surface Reduction | Audit | 15 | Low |
| 1123 | Controlled Folder Access | Block | 35 | Medium |
| 1124 | Controlled Folder Access | Audit | 12 | Low |
| 1125 | Network Protection | Audit | 12 | Low |
| 1126 | Network Protection | Block | 40 | Medium |
| 5007 | Defender configuration | Configuration | 18 | Low |

The scores are deliberately conservative. A Defender block is a meaningful local review signal, but it is not a malware verdict. Audit events describe behavior that would have been blocked under a different policy mode. Event 5007 records a setting change that can be routine, administrative, policy-driven, or suspicious depending on surrounding evidence.

Microsoft's event references confirm the mode mappings for [ASR and Controlled Folder Access events](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events) and [Network Protection events](https://learn.microsoft.com/en-us/defender-endpoint/evaluate-network-protection).

## Normalized record

`ProtectionControlEvent` preserves:

- control and mode;
- event ID, timestamp, provider, and source channel;
- process path, target/resource, and ASR rule ID when available;
- generated human-readable summary and rendered message when available;
- raw event reference including channel and event record ID;
- parse confidence, severity, bounded risk score, and parse warnings;
- original sanitized fixture XML or live event XML as inert metadata for local inspection.

Missing fields produce parse warnings and lower parse confidence. They do not crash collection or raise the event's suspicion score.

## Fixture-first interface

The provider is implemented in `ironshield/defender_events.py`:

```python
from pathlib import Path

from ironshield.defender_events import DefenderOperationalEventProvider

provider = DefenderOperationalEventProvider()
result = provider.parse_file(Path("tests/fixtures/defender_operational/1121_asr_block.xml"))

if result.event:
    print(result.event.summary)
```

`parse_xml()` accepts a saved Windows Event XML string. `parse_record()` accepts the dictionary shape returned by IronShield's existing read-only `Get-WinEvent` adapter and can fall back to rendered message fields when XML data is incomplete.

Unknown Defender event IDs return an ignored parse result rather than being forced into one of the supported control types. Malformed XML returns warnings without raising through collection.

## Live integration

The existing behavior collector now requests the supported IDs from `Microsoft-Windows-Windows Defender/Operational`. This is the same bounded, read-only adapter used for the other Windows event providers. Provider absence, permission limits, empty logs, and parse failures are reported as provider coverage status instead of causing the behavior check to fail.

Tests do not access the live event log and do not require administrator privileges.

## Timeline, correlation, and reports

Normalized events become `defender_control` timeline entries with human-readable subjects such as:

- `ASR blocked potentially obfuscated script execution from powershell.exe`
- `Controlled Folder Access blocked unknown.exe from modifying C:\Lab\Documents\quarterly-report.docx`
- `Network Protection blocked unknown.exe from accessing blocked.example.invalid`
- `Defender configuration changed: PUAProtection`

Exact process paths and target file paths create transparent `defender_process_path` and `defender_target_path` evidence links. IronShield does not correlate these events by time or process name alone and does not mutate a correlated file/process score.

HTML, Markdown, and JSON reports include a Defender Controls section grouped by control and severity, short control explanations, parse warnings, and an attribution limitation.

## Fixtures and validation

Sanitized fixtures are under `tests/fixtures/defender_operational`. They use fake `C:\Lab` paths, a fake `LAB` account/domain, and reserved `.invalid` destinations. No live records, tokens, private usernames, or malware samples are included.

Run focused tests:

```powershell
python -m unittest tests.test_defender_events tests.test_reports tests.test_telemetry
```

Run the complete suite:

```powershell
python -m unittest discover -s tests
```

## Limitations and next step

These events report Defender control decisions and changes, not complete causality. Log retention, policy configuration, provider availability, missing fields, localization, and OS/Defender version differences can limit context. Event 5007 especially needs nearby user, policy, process, and change-history evidence.

USN Change Journal checkpointing and Download Origin Chain analysis are now implemented as the next evidence layers. The next recommended feature is a read-only Execution Evidence Chain using fixture-first Prefetch and Amcache context, with careful wording that distinguishes execution-related evidence from installation inventory and confirmed malicious behavior.
