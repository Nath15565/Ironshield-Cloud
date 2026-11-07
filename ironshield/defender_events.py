from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .models import DetectionReason, ProtectionControlEvent, TimelineEvent, risk_level
from .identity import digest, event_record_key


DEFENDER_PROVIDER = "Microsoft-Windows-Windows Defender"
DEFENDER_OPERATIONAL_LOG = "Microsoft-Windows-Windows Defender/Operational"
SUPPORTED_EVENT_IDS = frozenset({1121, 1122, 1123, 1124, 1125, 1126, 5007})


@dataclass(frozen=True)
class _EventProfile:
    control: str
    mode: str
    risk_score: int


EVENT_PROFILES = {
    1121: _EventProfile("ASR", "block", 45),
    1122: _EventProfile("ASR", "audit", 15),
    1123: _EventProfile("ControlledFolderAccess", "block", 35),
    1124: _EventProfile("ControlledFolderAccess", "audit", 12),
    1125: _EventProfile("NetworkProtection", "audit", 12),
    1126: _EventProfile("NetworkProtection", "block", 40),
    5007: _EventProfile("DefenderConfig", "configuration", 18),
}

ASR_RULE_NAMES = {
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "potentially obfuscated script execution",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "script-launched downloaded executable content",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Office child-process creation",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Office executable-content creation",
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Office code injection",
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "LSASS credential access",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "email or webmail executable content",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "abuse of vulnerable signed drivers",
}


@dataclass(frozen=True)
class DefenderEventParseResult:
    event: ProtectionControlEvent | None = None
    warnings: tuple[str, ...] = ()
    ignored: bool = False
    event_id: int | None = None


class DefenderOperationalEventProvider:
    """Fixture-first parser for Microsoft Defender Operational event records.

    The provider accepts saved event XML or the dictionary shape already emitted
    by IronShield's read-only Get-WinEvent adapter. It never changes Defender
    configuration and does not require live event-log access for parsing tests.
    """

    def parse_file(self, path: Path) -> DefenderEventParseResult:
        try:
            raw_xml = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            return DefenderEventParseResult(warnings=(f"Could not read Defender event fixture: {exc}",))
        return self.parse_xml(raw_xml, source_path=str(path))

    def parse_xml(self, raw_xml: str, source_path: str | None = None) -> DefenderEventParseResult:
        return self._parse_record({}, raw_xml=raw_xml, source_path=source_path)

    def parse_record(self, record: Mapping[str, object]) -> DefenderEventParseResult:
        provider_hint = _optional_text(record.get("ProviderName"))
        event_id_hint = _optional_int(record.get("Id"))
        if provider_hint and not _is_defender_provider(provider_hint):
            return DefenderEventParseResult(ignored=True, event_id=event_id_hint)
        if event_id_hint is not None and event_id_hint not in SUPPORTED_EVENT_IDS:
            return DefenderEventParseResult(ignored=True, event_id=event_id_hint)
        raw_xml = _optional_text(record.get("Xml") or record.get("XML") or record.get("RawXml"))
        return self._parse_record(record, raw_xml=raw_xml, source_path=None)

    def _parse_record(
        self,
        record: Mapping[str, object],
        *,
        raw_xml: str,
        source_path: str | None,
    ) -> DefenderEventParseResult:
        system_fields: dict[str, str] = {}
        event_fields: dict[str, str] = {}
        rendered_message = ""
        warnings: list[str] = []

        if raw_xml:
            system_fields, event_fields, rendered_message, xml_warnings = _extract_xml(raw_xml)
            warnings.extend(xml_warnings)

        message = _first_text(record.get("Message"), rendered_message)
        message_fields = _extract_message_fields(message)
        row_event_data = record.get("EventData")
        if isinstance(row_event_data, Mapping):
            for key, value in row_event_data.items():
                text = _optional_text(value)
                if text:
                    event_fields.setdefault(str(key), text)
        for key, value in message_fields.items():
            event_fields.setdefault(key, value)

        event_id = _optional_int(record.get("Id")) or _optional_int(system_fields.get("EventID"))
        if event_id is None:
            warnings.append("Missing or invalid Defender event ID.")
            return DefenderEventParseResult(warnings=tuple(_dedupe(warnings)))

        provider_value = _first_text(record.get("ProviderName"), system_fields.get("ProviderName"))
        if provider_value and not _is_defender_provider(provider_value):
            warnings.append(f"Ignored event from non-Defender provider: {provider_value}.")
            return DefenderEventParseResult(
                warnings=tuple(_dedupe(warnings)), ignored=True, event_id=event_id
            )
        if event_id not in SUPPORTED_EVENT_IDS:
            return DefenderEventParseResult(
                warnings=tuple(_dedupe(warnings)), ignored=True, event_id=event_id
            )

        profile = EVENT_PROFILES[event_id]
        provider = provider_value or DEFENDER_PROVIDER
        if not provider_value:
            warnings.append("Missing provider name; classified from the supported Defender event ID.")

        source = _first_text(record.get("LogName"), system_fields.get("Channel"), DEFENDER_OPERATIONAL_LOG)
        timestamp = _first_text(
            system_fields.get("TimeCreated"),
            record.get("TimeCreated"),
            _field(event_fields, "Detection Time", "DetectionTime"),
        )
        if not timestamp:
            warnings.append("Missing event timestamp.")

        process_path = _optional_text(
            _field(event_fields, "Process Name", "ProcessName", "Application Name", "Image")
        ) or None
        event_data_id = _optional_text(_field(event_fields, "ID", "Rule ID", "RuleId")) or None
        rule_id = event_data_id if profile.control == "ASR" else None
        old_value = _optional_text(_field(event_fields, "Old Value", "OldValue")) or None
        new_value = _optional_text(_field(event_fields, "New Value", "NewValue")) or None
        if profile.control == "NetworkProtection":
            target = _optional_text(_field(event_fields, "Destination", "Target", "Path")) or None
        elif profile.control == "DefenderConfig":
            target = _config_setting(old_value, new_value)
        else:
            target = _optional_text(
                _field(event_fields, "Path", "Involved File", "Target", "Target Commandline")
            ) or None

        if profile.control != "DefenderConfig":
            if not process_path:
                warnings.append("Missing process path for Defender control event.")
            if not target:
                warnings.append("Missing target or resource for Defender control event.")
        if profile.control == "ASR" and not rule_id:
            warnings.append("Missing ASR rule ID.")
        if profile.control == "DefenderConfig":
            if not old_value:
                warnings.append("Missing previous Defender configuration value.")
            if not new_value:
                warnings.append("Missing new Defender configuration value.")

        summary = _build_summary(profile.control, profile.mode, process_path, target, rule_id)
        normalized_message = (
            message.strip()
            if message
            else _build_message(summary, process_path, target, rule_id, old_value, new_value)
        )
        confidence = _parse_confidence(warnings)
        record_id = _first_text(record.get("RecordId"), system_fields.get("EventRecordID"))
        computer = _first_text(record.get("MachineName"), system_fields.get("Computer"))
        raw_reference = _compact_mapping(
            {
                "provider": provider,
                "channel": source,
                "event_id": event_id,
                "event_record_id": record_id,
                "computer": computer,
                "source_path": source_path or "",
            }
        )
        metadata: dict[str, Any] = {
            "event_data": dict(event_fields),
            "event_data_id": event_data_id,
            "detection_time": _optional_text(_field(event_fields, "Detection Time", "DetectionTime")),
            "user": _optional_text(_field(event_fields, "User")),
            "old_value": old_value,
            "new_value": new_value,
            "target_command_line": _optional_text(_field(event_fields, "Target Commandline", "TargetCommandline")),
            "parent_command_line": _optional_text(_field(event_fields, "Parent Commandline", "ParentCommandline")),
            "involved_file": _optional_text(_field(event_fields, "Involved File", "InvolvedFile")),
            "rule_name": _asr_rule_name(rule_id),
        }
        if raw_xml:
            metadata["raw_xml"] = raw_xml
        metadata = {key: value for key, value in metadata.items() if value not in (None, "", {}, [])}

        event = ProtectionControlEvent(
            control=profile.control,
            mode=profile.mode,
            event_id=event_id,
            timestamp=timestamp,
            provider=provider,
            source=source,
            process_path=process_path,
            target=target,
            rule_id=rule_id,
            message=normalized_message,
            summary=summary,
            raw_event_reference=raw_reference,
            confidence=confidence,
            severity=risk_level(profile.risk_score),
            risk_score=profile.risk_score,
            parse_warnings=_dedupe(warnings),
            metadata=metadata,
        )
        return DefenderEventParseResult(
            event=event,
            warnings=tuple(event.parse_warnings),
            event_id=event_id,
        )


def protection_event_to_timeline(event: ProtectionControlEvent) -> TimelineEvent:
    code, label, detail = _reason_for_event(event)
    reason = DetectionReason(code=code, label=label, detail=detail, score=event.risk_score)
    payload = event.to_dict()
    fingerprint = _event_fingerprint(event)
    metadata: dict[str, Any] = {
        "protection_control_event": True,
        "control": event.control,
        "mode": event.mode,
        "process_path": event.process_path,
        "target": event.target,
        "resource": event.target,
        "rule_id": event.rule_id,
        "confidence": event.confidence,
        "severity": event.severity,
        "parse_warnings": list(event.parse_warnings),
        "raw_event_reference": dict(event.raw_event_reference),
        "protection_event": payload,
        "event_fingerprint": fingerprint,
        "activity_state": "historical",
    }
    metadata.update(event.metadata)
    metadata = {key: value for key, value in metadata.items() if value is not None}
    return TimelineEvent(
        timestamp=event.timestamp,
        provider=event.provider,
        event_id=event.event_id,
        category="defender_control",
        subject=event.summary,
        detail=event.message,
        risk_score=event.risk_score,
        risk_level=event.severity,
        reasons=[reason],
        metadata=metadata,
    )


def protection_events_from_timeline(events: Iterable[TimelineEvent]) -> list[ProtectionControlEvent]:
    protection_events: list[ProtectionControlEvent] = []
    for event in events:
        payload = event.metadata.get("protection_event")
        if not isinstance(payload, dict):
            continue
        try:
            protection_events.append(ProtectionControlEvent.from_dict(payload))
        except (TypeError, ValueError):
            continue
    return protection_events


def _extract_xml(raw_xml: str) -> tuple[dict[str, str], dict[str, str], str, list[str]]:
    try:
        root = ET.fromstring(raw_xml)
    except (ET.ParseError, ValueError) as exc:
        return {}, {}, "", [f"Malformed Defender event XML: {exc}"]

    if _local_name(root.tag) != "Event":
        event_nodes = [node for node in root.iter() if _local_name(node.tag) == "Event"]
        if not event_nodes:
            return {}, {}, "", ["XML does not contain a Windows Event record."]
        root = event_nodes[0]

    system_fields: dict[str, str] = {}
    event_fields: dict[str, str] = {}
    rendered_message = ""
    for element in root.iter():
        name = _local_name(element.tag)
        text = (element.text or "").strip()
        if name == "Provider":
            provider_name = (element.attrib.get("Name") or "").strip()
            if provider_name:
                system_fields.setdefault("ProviderName", provider_name)
        elif name == "EventID" and text:
            system_fields.setdefault("EventID", text)
        elif name == "TimeCreated":
            system_time = (element.attrib.get("SystemTime") or "").strip()
            if system_time:
                system_fields.setdefault("TimeCreated", system_time)
        elif name in {"EventRecordID", "Channel", "Computer"} and text:
            system_fields.setdefault(name, text)
        elif name == "Data":
            field_name = (element.attrib.get("Name") or "").strip()
            if field_name and text:
                event_fields.setdefault(field_name, text)
        elif name == "Message" and text:
            rendered_message = text
    return system_fields, event_fields, rendered_message, []


def _extract_message_fields(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in message.splitlines():
        match = re.match(r"^\s*([^:]{1,80}):\s*(.*?)\s*$", line)
        if not match:
            continue
        key, value = match.groups()
        if value:
            fields.setdefault(key.strip(), value.strip())
    return fields


def _build_summary(control: str, mode: str, process_path: str | None, target: str | None, rule_id: str | None) -> str:
    process_name = _windows_basename(process_path) or "an unknown process"
    if control == "ASR":
        action = "blocked" if mode == "block" else "audited"
        rule_name = _asr_rule_name(rule_id) or "a protected operation"
        return f"ASR {action} {rule_name} from {process_name}"
    if control == "ControlledFolderAccess":
        action = "blocked" if mode == "block" else "audited"
        resource = target or "a protected resource"
        return f"Controlled Folder Access {action} {process_name} from modifying {resource}"
    if control == "NetworkProtection":
        action = "blocked" if mode == "block" else "audited"
        destination = _destination_label(target) or "an unknown destination"
        return f"Network Protection {action} {process_name} from accessing {destination}"
    if target:
        return f"Defender configuration changed: {target}"
    return "Defender configuration changed"


def _build_message(
    summary: str,
    process_path: str | None,
    target: str | None,
    rule_id: str | None,
    old_value: str | None,
    new_value: str | None,
) -> str:
    context = [summary]
    if process_path:
        context.append(f"Process: {process_path}")
    if target:
        context.append(f"Target: {target}")
    if rule_id:
        context.append(f"Rule ID: {rule_id}")
    if old_value:
        context.append(f"Old value: {old_value}")
    if new_value:
        context.append(f"New value: {new_value}")
    return "; ".join(context)


def _reason_for_event(event: ProtectionControlEvent) -> tuple[str, str, str]:
    control_code = {
        "ASR": "asr",
        "ControlledFolderAccess": "controlled_folder_access",
        "NetworkProtection": "network_protection",
        "DefenderConfig": "defender_config",
    }.get(event.control, re.sub(r"(?<!^)(?=[A-Z])", "_", event.control).casefold())
    code = "defender_config_change" if event.control == "DefenderConfig" else f"defender_{control_code}_{event.mode}"
    control_label = {
        "ASR": "ASR",
        "ControlledFolderAccess": "Controlled Folder Access",
        "NetworkProtection": "Network Protection",
        "DefenderConfig": "configuration",
    }.get(event.control, event.control)
    if event.mode == "block":
        return (
            code,
            f"Defender {control_label} block requires review",
            "Microsoft Defender recorded and blocked this control event. Review the correlated process and target; the event is suspicious evidence, not malware attribution.",
        )
    if event.mode == "audit":
        return (
            code,
            f"Defender {control_label} audit evidence",
            "Microsoft Defender recorded an audited control event. The activity was not blocked, so review nearby evidence before drawing a conclusion.",
        )
    return (
        code,
        "Defender configuration change requires context",
        "Microsoft Defender recorded a configuration change. Changes can be routine or administrative and do not establish malware activity by themselves.",
    )


def _parse_confidence(warnings: list[str]) -> str:
    context_warnings = sum(
        1
        for warning in warnings
        if warning.startswith("Missing process")
        or warning.startswith("Missing target")
        or warning.startswith("Missing ASR")
        or warning.startswith("Missing previous")
        or warning.startswith("Missing new")
    )
    if context_warnings >= 2:
        return "low"
    if (
        context_warnings == 1
        or any(warning.startswith("Missing event timestamp") for warning in warnings)
        or any(warning.startswith("Malformed Defender event XML") for warning in warnings)
    ):
        return "medium"
    return "high"


def _config_setting(old_value: str | None, new_value: str | None) -> str | None:
    value = new_value or old_value
    if not value:
        return None
    setting_path = value.split("=", 1)[0].strip().rstrip("\\/")
    if not setting_path:
        return None
    return re.split(r"[\\/]", setting_path)[-1].strip() or setting_path


def _asr_rule_name(rule_id: str | None) -> str | None:
    normalized = (rule_id or "").strip().strip("{}").casefold()
    return ASR_RULE_NAMES.get(normalized)


def _field(fields: Mapping[str, str], *names: str) -> str:
    normalized = {_field_key(key): value for key, value in fields.items()}
    for name in names:
        value = normalized.get(_field_key(name), "")
        if value:
            return value
    return ""


def _field_key(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def _is_defender_provider(value: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", value.casefold())
    return normalized in {
        "microsoftwindowswindowsdefender",
        "windowsdefender",
    } or "microsoftwindowswindowsdefender" in normalized


def _event_fingerprint(event: ProtectionControlEvent) -> str:
    identity = event_record_key(event.provider, event.event_id, event.timestamp,
                                {"raw_event_reference": event.raw_event_reference})
    if identity:
        return identity
    record_id = str(event.raw_event_reference.get("event_record_id", ""))
    parts = (
        event.provider,
        str(event.event_id),
        event.timestamp,
        record_id,
        event.process_path or "",
        event.target or "",
        event.rule_id or "",
    )
    return digest("incomplete-defender-v2", parts, event.raw_event_reference, event.metadata, event.message)


def _destination_label(value: str | None) -> str:
    if not value:
        return ""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    return parsed.netloc or parsed.path or value


def _windows_basename(value: str | None) -> str:
    if not value:
        return ""
    normalized = value.replace("/", "\\")
    return PureWindowsPath(normalized).name or normalized


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _optional_int(value: object) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _optional_text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _first_text(*values: object) -> str:
    for value in values:
        text = _optional_text(value)
        if text:
            return text
    return ""


def _compact_mapping(values: Mapping[str, object]) -> dict[str, Any]:
    return {str(key): value for key, value in values.items() if value not in (None, "")}


def _dedupe(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if str(value)))
