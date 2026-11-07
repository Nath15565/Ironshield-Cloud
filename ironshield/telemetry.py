from __future__ import annotations

from .providers import collection_statuses, collection_complete

import json
import os
import re
import subprocess
from .windows_launch import trusted_executable, launch_options
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from .defender_events import (
    DefenderOperationalEventProvider,
    protection_event_to_timeline,
    protection_events_from_timeline,
)
from .models import BehaviorFinding, BehaviorSummary, DetectionReason, NetworkConnection, ProcessItem, TimelineEvent, risk_level, utc_now_iso
from .paths import app_data_dir
from .identity import digest, event_record_key, normalize_event_process, utc_timestamp


OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe"}
BROWSER_APPS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"}
SHELL_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}
SCRIPT_ENGINES = {"wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe"}
NETWORK_TOOLS = {"curl.exe", "wget.exe", "ftp.exe", "bitsadmin.exe", "certutil.exe", "net.exe", "netsh.exe", "ssh.exe", "scp.exe"}
LOCAL_REMOTE_ADDRESSES = {"", "0.0.0.0", "::", "::1", "127.0.0.1"}
DEFENDER_EVENT_PROVIDER = DefenderOperationalEventProvider()


@dataclass
class OfflineIndicators:
    domains: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path | None = None) -> "OfflineIndicators":
        path = path or app_data_dir() / "offline-indicators.json"
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        domains = {str(item).casefold() for item in payload.get("domains", []) if str(item).strip()}
        ips = {str(item).strip() for item in payload.get("ips", []) if str(item).strip()}
        return cls(domains=domains, ips=ips)


class EndpointBaseline:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or app_data_dir() / "network-baseline.json"
        self.endpoints: set[str] = set()
        self.load()

    def load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.endpoints = set()
            return
        if payload.get("version") != 1:
            self.endpoints = set()
            return
        self.endpoints = {str(item) for item in payload.get("endpoints", [])}

    def is_first_seen(self, endpoint: str) -> bool:
        return endpoint not in self.endpoints

    def remember(self, endpoint: str) -> None:
        self.endpoints.add(endpoint)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "endpoints": sorted(self.endpoints)}
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


@dataclass(frozen=True)
class PowerShellTimelineAnalysis:
    reasons: list[DetectionReason]
    metadata: dict[str, Any]
    score: int


class BehaviorCollector:
    def __init__(
        self,
        indicators: OfflineIndicators | None = None,
        baseline: EndpointBaseline | None = None,
        timeout_seconds: float = 10.0,
        event_log_max_events: int = 80,
    ) -> None:
        self.indicators = indicators or OfflineIndicators.load()
        self.baseline = baseline or EndpointBaseline()
        self.timeout_seconds = timeout_seconds
        self.event_log_max_events = event_log_max_events

    def collect(self, processes: list[ProcessItem]) -> BehaviorSummary:
        provider_status = {
            "process_snapshot": ("Collected current process snapshot." if collection_complete(collection_statuses(processes, "process_snapshot")) else "Limited process snapshot: " + "; ".join(item.detail for item in collection_statuses(processes, "process_snapshot"))),
            "network_snapshot": "Current TCP snapshot only; beaconing and TLS fingerprints require future telemetry providers.",
            "credential_access": "Not collected in v1; IronShield does not open LSASS or credential stores.",
        }
        findings = evaluate_process_relationships(processes)
        network_connections, network_status = self.collect_network_connections(processes)
        provider_status.update(network_status)
        timeline_events, event_status = self.collect_event_log_timeline()
        provider_status.update(event_status)
        return BehaviorSummary(
            findings=sorted(findings, key=lambda item: (-item.risk_score, item.category, item.subject.casefold())),
            network_connections=sorted(network_connections, key=lambda item: (-item.risk_score, item.remote_address, item.remote_port or 0)),
            timeline_events=sorted(timeline_events, key=lambda item: item.timestamp, reverse=True),
            protection_events=protection_events_from_timeline(timeline_events),
            provider_status=provider_status,
        )

    def collect_network_connections(self, processes: list[ProcessItem]) -> tuple[list[NetworkConnection], dict[str, str]]:
        if os.name != "nt":
            return [], {"network_connections": "Unsupported platform for Windows TCP snapshot."}
        command = [
            trusted_executable("powershell"),
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            (
                "Get-NetTCPConnection | "
                "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | "
                "ConvertTo-Json -Depth 2 -Compress"
            ),
        ]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout_seconds, check=False, **launch_options())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], {"network_connections": f"Unavailable: {exc}"}
        if completed.returncode != 0 or not completed.stdout.strip():
            detail = (completed.stderr or completed.stdout).strip() or "No TCP data returned."
            return [], {"network_connections": detail[:240]}
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            return [], {"network_connections": f"Parse failed: {exc}"}
        if isinstance(payload, dict):
            payload = [payload]
        process_names = {item.pid: item.name for item in processes}
        connections: list[NetworkConnection] = []
        for row in payload:
            remote_address = str(row.get("RemoteAddress") or "")
            if _is_uninteresting_remote(remote_address):
                continue
            try:
                pid = int(row.get("OwningProcess") or 0) or None
            except (TypeError, ValueError):
                pid = None
            connection = build_network_connection(
                protocol="TCP",
                local_address=str(row.get("LocalAddress") or ""),
                local_port=_optional_int(row.get("LocalPort")),
                remote_address=remote_address,
                remote_port=_optional_int(row.get("RemotePort")),
                state=str(row.get("State") or ""),
                pid=pid,
                process_name=process_names.get(pid or 0),
                indicators=self.indicators,
                baseline=self.baseline,
            )
            connections.append(connection)
        try:
            self.baseline.save()
        except OSError as exc:
            return connections, {"network_connections": f"Collected, but baseline could not be saved: {exc}"}
        return connections, {"network_connections": f"Collected {len(connections)} outbound TCP endpoint(s)."}

    def collect_event_log_timeline(self) -> tuple[list[TimelineEvent], dict[str, str]]:
        if os.name != "nt":
            return [], {"event_logs": "Unsupported platform for Windows event-log snapshot."}
        specs = [
            ("sysmon", "Microsoft-Windows-Sysmon/Operational", "1,10,11,12,13,14"),
            ("security_4688", "Security", "4688"),
            ("powershell_4104", "Microsoft-Windows-PowerShell/Operational", "4104"),
            (
                "defender_controls",
                "Microsoft-Windows-Windows Defender/Operational",
                "1121,1122,1123,1124,1125,1126,5007",
            ),
        ]
        events: list[TimelineEvent] = []
        statuses: dict[str, str] = {}
        for name, log_name, event_ids in specs:
            rows, status = self._read_event_log_rows(log_name, event_ids)
            statuses[f"event_log_{name}"] = status
            for row in rows:
                event = timeline_event_from_log_row(row)
                if event is not None:
                    events.append(event)
        return events, statuses

    def _read_event_log_rows(self, log_name: str, event_ids: str) -> tuple[list[dict[str, object]], str]:
        script = (
            f"$ids=@({event_ids}); "
            f"Get-WinEvent -FilterHashtable @{{LogName='{log_name}'; Id=$ids}} "
            f"-MaxEvents {self.event_log_max_events} -ErrorAction Stop | "
            "ForEach-Object { "
            "$event=$_; $userId=$null; $user=$null; "
            "if ($event.UserId) { "
            "$userId=$event.UserId.Value; "
            "try { $user=$event.UserId.Translate([System.Security.Principal.NTAccount]).Value } catch { $user=$userId } "
            "} "
            "[PSCustomObject]@{"
            "TimeCreated=$event.TimeCreated;"
            "ProviderName=$event.ProviderName;"
            "Id=$event.Id;"
            "RecordId=$event.RecordId;"
            "MachineName=$event.MachineName;"
            "UserId=$userId;"
            "User=$user;"
            "ExecutionProcessId=$event.ProcessId;LogName=$event.LogName;"
            "Message=$event.Message;"
            "Xml=$event.ToXml()"
            "} "
            "} | ConvertTo-Json -Depth 5 -Compress"
        )
        command = [trusted_executable("powershell"), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout_seconds, check=False, **launch_options())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [], f"Unavailable: {exc}"
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip() or "No events returned."
            return [], "Failed: " + detail[:240]
        if not completed.stdout.strip():
            return [], "No matching events returned."
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            return [], f"Parse failed: {exc}"
        if isinstance(payload, dict):
            payload = [payload]
        rows = [row for row in payload if isinstance(row, dict)]
        return rows, f"Read {len(rows)} recent event(s)."


def evaluate_process_relationships(processes: list[ProcessItem]) -> list[BehaviorFinding]:
    by_pid = {item.pid: item for item in processes if item.pid}
    findings: list[BehaviorFinding] = []
    for item in processes:
        parent = by_pid.get(item.parent_pid or 0)
        if parent is None or not utc_timestamp(parent.process_created_at) or not utc_timestamp(item.process_created_at):
            continue
        if utc_timestamp(parent.process_created_at).rstrip("Z") > utc_timestamp(item.process_created_at).rstrip("Z"):
            continue  # The current owner of the parent PID started after this child.
        parent_name = (item.parent_name or by_pid.get(item.parent_pid or 0, ProcessItem(0, "", None, 0, "Clean")).name).casefold()
        child_name = item.name.casefold()
        if not parent_name:
            continue
        if parent_name in OFFICE_APPS and child_name in SHELL_CHILDREN:
            findings.append(
                _behavior_finding(
                    "process_tree",
                    f"{item.parent_name or parent_name} -> {item.name}",
                    "office_shell_child",
                    "Office spawned a shell or script host",
                    "Current process snapshot shows an Office process spawning a shell, script host, or DLL loader.",
                    45,
                    item,
                )
            )
        if parent_name in BROWSER_APPS and child_name == "rundll32.exe":
            findings.append(
                _behavior_finding(
                    "process_tree",
                    f"{item.parent_name or parent_name} -> {item.name}",
                    "browser_rundll32_child",
                    "Browser spawned rundll32",
                    "Current process snapshot shows a browser process spawning rundll32.exe.",
                    35,
                    item,
                )
            )
        if child_name in {"powershell.exe", "pwsh.exe"} and parent_name in OFFICE_APPS | BROWSER_APPS | {"acrord32.exe", "java.exe"}:
            findings.append(
                _behavior_finding(
                    "process_tree",
                    f"{item.parent_name or parent_name} -> {item.name}",
                    "unusual_powershell_parent",
                    "PowerShell spawned by unusual parent",
                    "Current process snapshot shows PowerShell spawned by a document, browser, or plugin-style parent.",
                    35,
                    item,
                )
            )
        if parent_name in SCRIPT_ENGINES and child_name in NETWORK_TOOLS:
            findings.append(
                _behavior_finding(
                    "process_tree",
                    f"{item.parent_name or parent_name} -> {item.name}",
                    "script_engine_network_tool",
                    "Script engine spawned network tool",
                    "Current process snapshot shows a script engine spawning a command-line network utility.",
                    35,
                    item,
                )
            )
    return findings


def timeline_event_from_log_row(row: dict[str, object]) -> TimelineEvent | None:
    defender_result = DEFENDER_EVENT_PROVIDER.parse_record(row)
    if defender_result.event is not None:
        return protection_event_to_timeline(defender_result.event)

    raw_xml = _optional_text(row.get("Xml") or row.get("XML") or row.get("RawXml"))
    xml_fields, xml_error = extract_event_xml_fields(raw_xml)
    provider = _first_text(xml_fields.get("ProviderName"), row.get("ProviderName"), "Windows Event Log")
    event_id = _optional_int(xml_fields.get("EventID")) or _optional_int(row.get("Id"))
    timestamp = _first_text(xml_fields.get("TimeCreated"), row.get("TimeCreated"))
    message = _optional_text(row.get("Message"))
    if not message and event_id != 4104 and not raw_xml:
        return None

    metadata = extract_event_fields(message) if message else {}
    for key, value in xml_fields.items():
        if value:
            metadata[key] = value
    if message:
        metadata["raw_message"] = message
    if raw_xml:
        metadata["raw_xml"] = raw_xml
    if xml_error:
        metadata["xml_parse_error"] = xml_error
    _copy_row_metadata(row, metadata)
    _normalize_powershell_metadata(metadata)
    metadata["activity_state"] = "historical"
    normalize_event_process(provider, event_id, metadata)

    reasons: list[DetectionReason] = []
    category = "event_log"
    subject = _event_subject(provider, event_id, metadata)
    detail_source = message or raw_xml or subject
    detail = _compact_message(detail_source)

    image = _basename(metadata.get("process_path") or metadata.get("Image") or metadata.get("New Process Name") or metadata.get("ProcessName"))
    parent_image = _basename(metadata.get("parent_path") or metadata.get("ParentImage") or metadata.get("Creator Process Name") or metadata.get("ParentProcessName"))
    target_image = _basename(metadata.get("TargetImage"))
    target_object = metadata.get("TargetObject", "")
    powershell_score: int | None = None

    if parent_image in OFFICE_APPS and image in SHELL_CHILDREN:
        category = "process_creation"
        reasons.append(
            DetectionReason(
                "event_office_shell_child",
                "Historical Office shell child",
                "Event logs show an Office process spawning a shell, script host, or DLL loader.",
                45,
            )
        )
    if parent_image in BROWSER_APPS and image == "rundll32.exe":
        category = "process_creation"
        reasons.append(
            DetectionReason(
                "event_browser_rundll32_child",
                "Historical browser rundll32 child",
                "Event logs show a browser process spawning rundll32.exe.",
                35,
            )
        )
    if parent_image in SCRIPT_ENGINES and image in NETWORK_TOOLS:
        category = "process_creation"
        reasons.append(
            DetectionReason(
                "event_script_engine_network_tool",
                "Historical script engine network tool",
                "Event logs show a script engine spawning a command-line network utility.",
                35,
            )
        )
    if target_image == "lsass.exe" and event_id == 10:
        category = "credential_access"
        reasons.append(
            DetectionReason(
                "event_lsass_access",
                "Historical LSASS access",
                "Sysmon process-access telemetry indicates a process opened LSASS.",
                55,
            )
        )
    if event_id in {12, 13, 14} and _looks_like_persistence_registry(target_object):
        category = "registry_persistence"
        reasons.append(
            DetectionReason(
                "event_registry_persistence",
                "Historical registry persistence change",
                "Event logs show a change under a common Windows persistence location.",
                40,
            )
        )
    if event_id == 11 and _looks_like_appdata_dll(metadata.get("TargetFilename", "")):
        category = "file_write"
        reasons.append(
            DetectionReason(
                "event_appdata_dll_drop",
                "Historical AppData DLL write",
                "Sysmon file-create telemetry indicates a DLL was written under AppData.",
                38,
            )
        )
    if event_id == 4104:
        category = "powershell_script"
        subject = _powershell_event_subject(provider, event_id, metadata)
        analysis = analyze_powershell_4104(message, metadata)
        metadata.update(analysis.metadata)
        reasons.extend(analysis.reasons)
        powershell_score = analysis.score
        detail = _compact_message(str(analysis.metadata.get("script_block_text") or detail_source))
        if not detail:
            detail = "PowerShell script-block telemetry did not include script text."

    metadata["event_fingerprint"] = _event_fingerprint(provider, event_id, timestamp, metadata, message or raw_xml)

    if not reasons:
        return TimelineEvent(
            timestamp=timestamp,
            provider=provider,
            event_id=event_id,
            category=category,
            subject=subject,
            detail=detail,
            metadata=metadata,
        )
    score = powershell_score if powershell_score is not None else min(100, sum(reason.score for reason in reasons))
    return TimelineEvent(
        timestamp=timestamp,
        provider=provider,
        event_id=event_id,
        category=category,
        subject=subject,
        detail=detail,
        risk_score=score,
        risk_level=risk_level(score),
        reasons=reasons,
        metadata=metadata,
    )


def extract_event_xml_fields(raw_xml: str | None) -> tuple[dict[str, str], str | None]:
    fields: dict[str, str] = {}
    if not raw_xml:
        return fields, None
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        return fields, str(exc)

    data_index = 0
    for element in root.iter():
        name = _xml_local_name(element.tag)
        text = (element.text or "").strip()
        if name == "Provider":
            provider_name = element.attrib.get("Name", "").strip()
            if provider_name:
                fields.setdefault("ProviderName", provider_name)
        elif name == "EventID" and text:
            fields.setdefault("EventID", text)
        elif name == "TimeCreated":
            timestamp = element.attrib.get("SystemTime", "").strip()
            if timestamp:
                fields.setdefault("TimeCreated", timestamp)
        elif name == "Execution":
            process_id = element.attrib.get("ProcessID", "").strip()
            thread_id = element.attrib.get("ThreadID", "").strip()
            if process_id:
                fields.setdefault("ExecutionProcessId", process_id)
            if thread_id:
                fields.setdefault("ThreadId", thread_id)
        elif name == "Security":
            user_sid = element.attrib.get("UserID", "").strip()
            if user_sid:
                fields.setdefault("UserSid", user_sid)
        elif name == "Computer" and text:
            fields.setdefault("Computer", text)
        elif name == "Channel" and text:
            fields.setdefault("Channel", text)
        elif name == "EventRecordID" and text:
            fields.setdefault("EventRecordID", text)
        elif name == "Data":
            data_name = element.attrib.get("Name", "").strip() or f"Data{data_index}"
            data_index += 1
            if text and data_name not in fields:
                fields[data_name] = text
    return fields, None


def analyze_powershell_4104(message: str, metadata: dict[str, Any]) -> PowerShellTimelineAnalysis:
    script_text = _extract_powershell_script_block(message, metadata)
    script_block_id = _first_text(
        metadata.get("ScriptBlockId"),
        metadata.get("ScriptBlock ID"),
        metadata.get("ScriptBlock ID "),
        metadata.get("ScriptBlockID"),
    )
    normalized = script_text.casefold()
    rules: list[dict[str, Any]] = []
    reasons: list[DetectionReason] = []

    base64_matches = _matches_any(
        normalized,
        (
            "-encodedcommand",
            "encodedcommand",
            "frombase64string",
            "[convert]::frombase64string",
        ),
    )
    if re.search(r"(?<![\w])-enc(?:odedcommand)?(?![\w])", normalized):
        base64_matches.append("-enc")
    network_matches = _matches_any(
        normalized,
        (
            "invoke-webrequest",
            "invoke-restmethod",
            "downloadstring",
            "downloadfile",
            "net.webclient",
            "start-bitstransfer",
            "http://",
            "https://",
        ),
    )
    if re.search(r"(?<![\w-])iwr(?![\w-])", normalized):
        network_matches.append("iwr")
    if re.search(r"(?<![\w-])curl(?![\w-])", normalized):
        network_matches.append("curl")
    execution_matches = _matches_any(
        normalized,
        (
            "invoke-expression",
            "start-process",
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "rundll32.exe",
            "regsvr32.exe",
        ),
    )
    if re.search(r"(?<![\w-])iex(?![\w-])", normalized):
        execution_matches.append("iex")

    if base64_matches and network_matches and execution_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_base64_network_execution_chain",
            "Historical PowerShell base64 network execution chain",
            "PowerShell script-block telemetry combines base64 decoding, network retrieval, and execution behavior in one chain.",
            95,
            base64_matches + network_matches + execution_matches,
        )

    defender_matches = _defender_tamper_matches(normalized)
    if defender_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_defender_tampering",
            "Historical Defender tampering command",
            "PowerShell script-block telemetry changes Microsoft Defender protections, exclusions, or monitoring settings.",
            90,
            defender_matches,
        )

    credential_matches = _credential_theft_matches(normalized)
    if credential_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_credential_access",
            "Historical credential-access PowerShell",
            "PowerShell script-block telemetry contains credential theft, dumping, or secrets-access markers.",
            90,
            credential_matches,
        )

    lsass_matches = _lsass_access_matches(normalized)
    if lsass_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_lsass_access",
            "Historical LSASS access PowerShell",
            "PowerShell script-block telemetry references LSASS dumping or process-memory access behavior.",
            90,
            lsass_matches,
        )

    persistence_matches = _persistence_matches(normalized)
    if persistence_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_persistence",
            "Historical PowerShell persistence change",
            "PowerShell script-block telemetry modifies common persistence locations or scheduled execution paths.",
            88,
            persistence_matches,
        )

    if base64_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_encoded_command",
            "Historical PowerShell encoded command",
            "PowerShell script-block telemetry contains encoded-command or base64 decoding markers.",
            65,
            base64_matches,
        )

    if network_matches and execution_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_download_execute_chain",
            "Historical PowerShell download-and-execute chain",
            "PowerShell script-block telemetry combines network retrieval with command execution behavior.",
            75,
            network_matches + execution_matches,
        )

    if execution_matches:
        iex_matches = [match for match in execution_matches if match in {"invoke-expression", "iex"}]
        if iex_matches:
            _add_powershell_rule(
                rules,
                reasons,
                "ps4104_invoke_expression",
                "Historical PowerShell Invoke-Expression",
                "PowerShell script-block telemetry uses Invoke-Expression or its alias to execute generated or downloaded text.",
                65,
                iex_matches,
            )

    reflection_matches = _matches_any(
        normalized,
        (
            "reflection.assembly",
            "[system.reflection.assembly]::load",
            "gettype(",
            "getmethod(",
            ".invoke(",
        ),
    )
    if reflection_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_reflection",
            "Historical PowerShell reflection",
            "PowerShell script-block telemetry uses .NET reflection patterns often seen in in-memory loading or evasion.",
            70,
            reflection_matches,
        )

    amsi_matches = _amsi_matches(normalized)
    if amsi_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_amsi_bypass",
            "Historical PowerShell AMSI bypass pattern",
            "PowerShell script-block telemetry references AMSI bypass or tampering markers.",
            80,
            amsi_matches,
        )

    execution_policy_matches = _matches_any(normalized, ("set-executionpolicy", "-executionpolicy bypass", "bypass -scope process"))
    if execution_policy_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_execution_policy_change",
            "Historical PowerShell execution-policy change",
            "PowerShell script-block telemetry changes or bypasses local script execution policy.",
            35,
            execution_policy_matches,
        )

    archive_matches = _matches_any(normalized, ("compress-archive", "expand-archive", "system.io.compression", "zipfile"))
    if archive_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_archive_action",
            "Historical PowerShell archive action",
            "PowerShell script-block telemetry performs archive or compression activity that may stage or unpack payloads.",
            30,
            archive_matches,
        )

    admin_matches = _admin_action_matches(normalized)
    if admin_matches:
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_suspicious_admin_action",
            "Historical suspicious PowerShell admin action",
            "PowerShell script-block telemetry performs sensitive local administration that may need review.",
            40,
            admin_matches,
        )

    if not reasons and script_text and _looks_like_read_only_powershell(normalized):
        _add_powershell_rule(
            rules,
            reasons,
            "ps4104_read_only_admin",
            "Historical read-only PowerShell",
            "PowerShell script-block telemetry appears limited to read-only or inventory-style administrative commands.",
            8,
            _read_only_matches(normalized),
        )

    matched_patterns = sorted({match for rule in rules for match in rule.get("matched_patterns", []) if match})
    score = max((reason.score for reason in reasons), default=0)
    return PowerShellTimelineAnalysis(
        reasons=reasons,
        score=score,
        metadata={
            "script_block_text": script_text,
            "script_block_text_missing": not bool(script_text),
            "script_block_id": script_block_id,
            "path": _first_text(metadata.get("Path"), metadata.get("ScriptPath")),
            "host_name": _first_text(metadata.get("HostName"), metadata.get("Host Application"), metadata.get("Computer")),
            "computer_name": _first_text(metadata.get("Computer"), metadata.get("MachineName")),
            "process_id": _first_text(metadata.get("ExecutionProcessId"), metadata.get("ProcessId"), metadata.get("Execution ProcessID"), metadata.get("Execution_ProcessID")),
            "user_account": _first_text(metadata.get("User"), metadata.get("Account Name"), metadata.get("SubjectUserName")),
            "user_sid": _first_text(metadata.get("UserSid"), metadata.get("UserId"), metadata.get("Security UserID")),
            "powershell_rules": rules,
            "matched_patterns": matched_patterns,
            "risk_contribution": score,
            "activity_state": "historical",
        },
    )


def _add_powershell_rule(
    rules: list[dict[str, Any]],
    reasons: list[DetectionReason],
    rule_id: str,
    label: str,
    explanation: str,
    score: int,
    matches: list[str],
) -> None:
    cleaned_matches = sorted({match for match in matches if match})
    if any(rule.get("rule_id") == rule_id for rule in rules):
        return
    rules.append(
        {
            "rule_id": rule_id,
            "label": label,
            "score": score,
            "matched_patterns": cleaned_matches,
            "explanation": explanation,
            "activity_state": "historical",
        }
    )
    reasons.append(DetectionReason(rule_id, label, explanation, score))


def _extract_powershell_script_block(message: str, metadata: dict[str, Any]) -> str:
    for key in ("ScriptBlockText", "Script Block Text", "script_block_text"):
        value = _optional_text(metadata.get(key))
        if value:
            return value
    match = re.search(
        r"(?is)creating\s+scriptblock\s+text\s*(?:\([^)]+\))?\s*:\s*(.*?)(?:\r?\n\s*scriptblock\s+id\s*:|\r?\n\s*path\s*:|$)",
        message,
    )
    if match:
        return match.group(1).strip()
    match = re.search(r"(?is)\bscriptblocktext\s*:\s*(.*?)(?:\r?\n\s*[A-Za-z][A-Za-z0-9 ]+\s*:|$)", message)
    if match:
        return match.group(1).strip()
    return ""


def _normalize_powershell_metadata(metadata: dict[str, Any]) -> None:
    canonical_pairs = {
        "ScriptBlockId": ("ScriptBlock ID", "ScriptBlockID", "ScriptBlock Id"),
        "ScriptBlockText": ("Script Block Text",),
        "UserSid": ("UserId", "Security UserID"),
        "Computer": ("MachineName",),
        "ProcessId": ("Execution ProcessID", "Execution_ProcessID"),
    }
    for canonical, candidates in canonical_pairs.items():
        if metadata.get(canonical):
            continue
        for candidate in candidates:
            value = _optional_text(metadata.get(candidate))
            if value:
                metadata[canonical] = value
                break


def _copy_row_metadata(row: dict[str, object], metadata: dict[str, Any]) -> None:
    row_pairs = {
        "RecordId": "EventRecordID",
        "MachineName": "Computer",
        "User": "User",
        "UserId": "UserSid",
        "ProcessId": "ExecutionProcessId",
        "ExecutionProcessId": "ExecutionProcessId",
        "LogName": "Channel",
    }
    for row_key, metadata_key in row_pairs.items():
        value = _optional_text(row.get(row_key))
        if value:
            metadata.setdefault(metadata_key, value)


def _powershell_event_subject(provider: str, event_id: int | None, metadata: dict[str, Any]) -> str:
    script_block_id = _first_text(metadata.get("ScriptBlockId"), metadata.get("script_block_id"))
    if script_block_id:
        return f"PowerShell ScriptBlock {script_block_id}"
    path = _first_text(metadata.get("Path"), metadata.get("path"))
    if path:
        return path
    script_text = _first_text(metadata.get("script_block_text"), metadata.get("ScriptBlockText"))
    if script_text:
        return f"PowerShell 4104: {_compact_message(script_text, 96)}"
    return f"{provider} event {event_id or ''}".strip()


def _event_fingerprint(provider: str, event_id: int | None, timestamp: str, metadata: dict[str, Any], fallback: str) -> str:
    return event_record_key(provider, event_id, timestamp, metadata) or digest(
        "incomplete-event-v2", provider, event_id, timestamp, metadata, fallback)


def _matches_any(value: str, markers: tuple[str, ...]) -> list[str]:
    return [marker for marker in markers if marker in value]


def _defender_tamper_matches(value: str) -> list[str]:
    matches: list[str] = []
    if "set-mppreference" in value:
        matches.append("set-mppreference")
    if "add-mppreference" in value:
        matches.append("add-mppreference")
    matches.extend(
        _matches_any(
            value,
            (
                "disablerealtimemonitoring",
                "disableioavprotection",
                "disablescriptscanning",
                "disablebehaviorMonitoring".casefold(),
                "disableantispyware",
                "exclusionpath",
                "exclusionprocess",
                "windows defender\\exclusions",
            ),
        )
    )
    if matches and any(marker.startswith("disable") or "exclusion" in marker for marker in matches):
        return sorted(set(matches))
    return []


def _credential_theft_matches(value: str) -> list[str]:
    return _matches_any(
        value,
        (
            "mimikatz",
            "sekurlsa",
            "lsadump",
            "dcsync",
            "ntds.dit",
            "sam.save",
            "dumpcred",
            "credsdump",
            "vaultcmd",
        ),
    )


def _lsass_access_matches(value: str) -> list[str]:
    markers = _matches_any(value, ("lsass", "comsvcs.dll", "minidump", "procdump", "createdump"))
    if "lsass" in markers and any(marker in markers for marker in ("comsvcs.dll", "minidump", "procdump", "createdump")):
        return markers
    if "comsvcs.dll" in markers and "minidump" in markers:
        return markers
    return []


def _persistence_matches(value: str) -> list[str]:
    return _matches_any(
        value,
        (
            "register-scheduledtask",
            "new-scheduledtask",
            "schtasks",
            "\\currentversion\\run",
            "\\currentversion\\runonce",
            "startup\\programs\\startup",
            "new-service",
            "set-service",
            "winlogon\\shell",
            "winlogon\\userinit",
        ),
    )


def _amsi_matches(value: str) -> list[str]:
    markers = _matches_any(value, ("amsiutils", "amsiinitfailed", "amsiscanbuffer", "amsi.dll"))
    if markers:
        return markers
    if "amsi" in value and any(marker in value for marker in ("bypass", "patch", "setvalue", "initfailed")):
        return ["amsi"]
    return []


def _admin_action_matches(value: str) -> list[str]:
    return _matches_any(
        value,
        (
            "new-localuser",
            "add-localgroupmember",
            "net localgroup administrators",
            "enable-psremoting",
            "set-itemproperty",
            "new-itemproperty",
            "takeown.exe",
            "icacls.exe",
        ),
    )


def _looks_like_read_only_powershell(value: str) -> bool:
    if any(marker in value for marker in ("invoke-expression", "iex", "set-", "new-", "remove-", "start-process", "downloadstring", "encodedcommand")):
        return False
    return bool(_read_only_matches(value))


def _read_only_matches(value: str) -> list[str]:
    matches = []
    for pattern in (r"\bget-[a-z0-9-]+", r"\btest-[a-z0-9-]+", r"\bselect-object\b", r"\bwhere-object\b", r"\bmeasure-object\b", r"\bformat-table\b"):
        matches.extend(match.group(0) for match in re.finditer(pattern, value))
    return sorted(set(matches))


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _first_text(*values: object) -> str:
    for value in values:
        text = _optional_text(value)
        if text:
            return text
    return ""


def _optional_text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def extract_event_fields(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw_line in message.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key and value and key not in fields:
            fields[key] = value
    # Sysmon XML-rendered messages often include key=value fragments.
    for key, value in re.findall(r"\b([A-Za-z][A-Za-z0-9 _]+)=([^;,\r\n]+)", message):
        normalized = key.strip()
        if normalized and normalized not in fields:
            fields[normalized] = value.strip()
    return fields


def _event_subject(provider: str, event_id: int | None, metadata: dict[str, str]) -> str:
    image = metadata.get("process_path") or metadata.get("Image") or metadata.get("New Process Name") or metadata.get("ProcessName")
    target = metadata.get("TargetImage") or metadata.get("TargetObject") or metadata.get("TargetFilename")
    if image and target:
        return f"{image} -> {target}"
    if image:
        return image
    if target:
        return target
    return f"{provider} event {event_id or ''}".strip()


def _compact_message(message: str, limit: int = 240) -> str:
    compact = " ".join(part.strip() for part in message.splitlines() if part.strip())
    return compact[:limit]


def _basename(path: str | None) -> str:
    if not path:
        return ""
    normalized = path.strip().strip('"').replace("/", "\\")
    return normalized.rsplit("\\", 1)[-1].casefold()


def _looks_like_persistence_registry(value: str) -> bool:
    normalized = value.casefold().replace("/", "\\")
    markers = (
        "\\currentversion\\run",
        "\\currentversion\\runonce",
        "\\policies\\explorer\\run",
        "\\winlogon\\shell",
        "\\winlogon\\userinit",
        "\\image file execution options\\",
        "\\windows\\appinit_dlls",
        "\\services\\",
    )
    return any(marker in normalized for marker in markers)


def _looks_like_appdata_dll(value: str) -> bool:
    normalized = value.casefold().replace("/", "\\")
    return normalized.endswith(".dll") and ("\\appdata\\roaming\\" in normalized or "\\appdata\\local\\" in normalized)


def _looks_like_suspicious_powershell(value: str) -> bool:
    markers = ("encodedcommand", "-enc", "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex ")
    return any(marker in value for marker in markers)


def build_network_connection(
    protocol: str,
    local_address: str,
    local_port: int | None,
    remote_address: str,
    remote_port: int | None,
    state: str,
    pid: int | None,
    process_name: str | None,
    indicators: OfflineIndicators,
    baseline: EndpointBaseline,
    domain: str | None = None,
) -> NetworkConnection:
    reasons: list[DetectionReason] = []
    normalized_domain = (domain or "").casefold()
    endpoint = f"{protocol}:{remote_address}:{remote_port or 0}"
    first_seen = baseline.is_first_seen(endpoint)
    if first_seen:
        reasons.append(
            DetectionReason(
                "first_seen_endpoint",
                "First-seen outbound endpoint",
                "Remote endpoint has not appeared in IronShield's local baseline before.",
                8,
            )
        )
    baseline.remember(endpoint)
    if remote_address in indicators.ips:
        reasons.append(
            DetectionReason(
                "offline_ip_indicator",
                "Offline IP indicator match",
                "Remote IP matches the local offline indicator list.",
                60,
            )
        )
    if normalized_domain and normalized_domain in indicators.domains:
        reasons.append(
            DetectionReason(
                "offline_domain_indicator",
                "Offline domain indicator match",
                "Remote domain matches the local offline indicator list.",
                60,
            )
        )
    score = min(100, sum(reason.score for reason in reasons))
    return NetworkConnection(
        protocol=protocol,
        local_address=local_address,
        local_port=local_port,
        remote_address=remote_address,
        remote_port=remote_port,
        state=state,
        pid=pid,
        process_name=process_name,
        domain=domain,
        first_seen=first_seen,
        risk_score=score,
        risk_level=risk_level(score),
        reasons=reasons,
    )


def _behavior_finding(
    category: str,
    subject: str,
    rule_id: str,
    label: str,
    detail: str,
    score: int,
    process: ProcessItem,
) -> BehaviorFinding:
    reason = DetectionReason(rule_id, label, detail, score)
    return BehaviorFinding(
        category=category,
        subject=subject,
        risk_score=score,
        risk_level=risk_level(score),
        reasons=[reason],
        detail=detail,
        metadata={
            "pid": process.pid,
            "process_name": process.name,
            "process_path": process.executable_path,
            "parent_pid": process.parent_pid,
            "parent_name": process.parent_name,
            "parent_path": process.parent_path,
            "command_line": process.command_line,
            "process_created_at": process.process_created_at,
            "parent_process_created_at": process.parent_process_created_at,
            "computer": process.computer,
        },
    )


def _is_uninteresting_remote(value: str) -> bool:
    if value in LOCAL_REMOTE_ADDRESSES:
        return True
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified or address.is_multicast


def _optional_int(value: object) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
