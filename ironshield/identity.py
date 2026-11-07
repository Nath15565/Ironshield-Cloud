"""Conservative identities: observations, file bytes and process instances differ."""
from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from uuid import UUID


def digest(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=True,
                                    default=str).encode("utf-8")).hexdigest()


def text_value(metadata: dict, *keys: str) -> str:
    for key in keys:
        value = metadata.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def utc_timestamp(value: object) -> str:
    text = str(value or "").strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        return ""
    # Windows timestamps can have seven fractional digits; datetime keeps six.
    fraction = re.search(r"[T ]\d{2}:\d{2}:\d{2}\.(\d+)", text)
    suffix = fraction.group(1).rstrip("0") if fraction else ""
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ("." + suffix if suffix else "") + "Z"


def positive_int(value: object) -> str:
    try:
        text = str(value).strip()
        number = int(text, 16 if text.lower().startswith("0x") else 10)
        return str(number) if number > 0 else ""
    except (TypeError, ValueError):
        return ""


def guid(value: object) -> str:
    try:
        parsed = UUID(str(value).strip().strip("{}"))
        return str(parsed) if parsed.int else ""
    except (ValueError, AttributeError):
        return ""


def sha256(value: object) -> str:
    text = str(value or "").strip().casefold()
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else ""


def event_record_key(provider: str, event_id: object, timestamp: str, metadata: dict) -> str:
    """Only complete source identities can deduplicate across collection runs.

    Timestamp distinguishes record IDs reused after a log clear. Display text,
    parser verdicts and collection time are deliberately not event identity.
    """
    # Older saved records retained XML without projecting its channel. Recover
    # System fields read-only so a new collection can reuse that evidence ID.
    raw_xml = metadata.get("raw_xml")
    if isinstance(raw_xml, str) and raw_xml.strip().startswith("<"):
        try:
            root = ET.fromstring(raw_xml)
            system = next((child for child in root if child.tag.rsplit("}", 1)[-1] == "System"), None)
            if system is not None:
                metadata = dict(metadata)
                for field in system:
                    name = field.tag.rsplit("}", 1)[-1]
                    if name in {"Computer", "Channel", "EventRecordID"} and field.text:
                        metadata[name] = field.text.strip()
                    elif name == "TimeCreated" and field.get("SystemTime"):
                        timestamp = field.get("SystemTime")
        except ET.ParseError:
            pass
    reference = metadata.get("raw_event_reference", {})
    if not isinstance(reference, dict):
        reference = {}
    host = text_value(metadata, "Computer", "computer", "computer_name", "MachineName") or text_value(reference, "computer")
    channel = text_value(metadata, "Channel", "channel", "LogName") or text_value(reference, "channel")
    record = positive_int(text_value(metadata, "EventRecordID", "RecordId", "event_record_id") or text_value(reference, "event_record_id"))
    time = utc_timestamp(timestamp)
    event = positive_int(event_id)
    if not all((host, channel, provider.strip(), record, time, event)):
        return ""
    return digest("windows-event-v2", host.casefold(), channel.casefold(), provider.strip().casefold(), event, record, time)


def process_key(metadata: dict, *, parent: bool = False) -> tuple[str, ...] | None:
    host = text_value(metadata, "computer", "Computer", "computer_name").casefold()
    prefix = "parent_" if parent else ""
    identifier = guid(metadata.get(prefix + "process_guid"))
    if host and identifier:
        return ("guid", host, identifier)
    pid = positive_int(metadata.get(prefix + "pid"))
    created = utc_timestamp(metadata.get(prefix + "process_created_at"))
    if host and pid and created:
        return ("pid-created", host, pid, created)
    return None


def source_run_ids(item) -> set[str]:
    values = item.metadata.get("source_run_ids", [])
    runs = {str(value) for value in values if value} if isinstance(values, list) else set()
    if item.source_run_id:
        runs.add(item.source_run_id)
    return runs


def normalize_event_process(provider: str, event_id: object, metadata: dict) -> None:
    """Map event *subject* fields, never the event-writer PID, to a process."""
    provider = provider.casefold()
    if provider == "microsoft-windows-sysmon":
        for output, source in (("process_guid", "ProcessGuid"), ("parent_process_guid", "ParentProcessGuid")):
            value = guid(metadata.get(source))
            if value:
                metadata[output] = value
        pairs = (("pid", "ProcessId"), ("parent_pid", "ParentProcessId"),
                 ("process_path", "Image"), ("parent_path", "ParentImage"),
                 ("command_line", "CommandLine"))
        hashes = text_value(metadata, "Hashes")
        match = re.search(r"(?:^|,)\s*SHA256=([0-9a-f]{64})(?:,|$)", hashes, re.I)
        if match:
            metadata["sha256"] = match.group(1).lower()
        if str(event_id) == "1":
            created = text_value(metadata, "UtcTime", "TimeCreated")
            metadata["process_created_at"] = utc_timestamp(created) or utc_timestamp(created + "Z")
    elif provider == "microsoft-windows-security-auditing" and str(event_id) == "4688":
        pairs = (("pid", "NewProcessId"), ("parent_pid", "ProcessId"),
                 ("process_path", "NewProcessName"), ("parent_path", "ParentProcessName"),
                 ("command_line", "CommandLine"))
    else:
        return
    for output, source in pairs:
        value = text_value(metadata, source)
        if output.endswith("pid"):
            value = positive_int(value)
        if value:
            metadata[output] = value
    host = text_value(metadata, "Computer", "MachineName")
    if host:
        metadata["computer"] = host
