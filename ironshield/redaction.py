"""Sanitize shareable copies while retaining original local evidence."""
import copy
import dataclasses
from enum import Enum
import re

_SECRET_KEY = re.compile(r"password|passwd|secret|token|credential|authorization|api[_-]?key", re.I)
_ARGUMENT = re.compile(r'''(?i)((?:--?|/)?(?:password|passwd|secret|token|access[_-]?token|api[_-]?key|authorization)\b\s*(?:[:=]\s*|\s+))(?:"[^"]*"|'[^']*'|[^\s,;<>]+)''')
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/=_\-.]+")
_URL = re.compile(r"(?i)\b(https?://)([^\s/<>]+@)")
_QUERY = re.compile(r"(?i)(https?://[^\s?#<>]+)[?#][^\s<>]*")
_RAW_FIELDS = {"command", "command_line", "commandline", "script_block_text", "raw_message", "raw_xml", "xml", "message", "arguments", "pathname"}
_RAW_FIELDS |= {"target_command_line", "parent_command_line", "process_command_line", "raw_reference", "raw_event_reference"}
_WITHHELD = "[REDACTED: raw command or event text]"
_METADATA_FIELDS = {"event_id", "provider", "channel", "record_id", "pid", "parent_pid",
                    "host", "computer", "timestamp", "sha256", "signature_status", "source",
                    "category", "detection_id", "threat_id", "process_created_at"}
_METADATA_FIELDS.add("protection_event")
_PROTECTION_FIELDS = {"control", "mode", "event_id", "timestamp", "provider", "source",
                      "process_path", "target", "resource", "rule_id", "summary", "confidence", "severity", "risk_score"}


def _key(value):
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _shareable_fields(fields):
    """Project raw-derived evidence to safe descriptors, including old stores.

    Used for both dataclasses and serialized dictionaries so case HTML/Markdown
    cannot diverge from JSON. Local originals are never modified.
    """
    result = dict(fields)
    evidence = "normalized_subject" in fields and "subject" in fields
    event = "subject" in fields and ("category" in fields or "kind" in fields)
    protection = "event_id" in fields and "provider" in fields and ("resource" in fields or "control" in fields)
    if evidence or event or protection:
        for name in ("subject", "normalized_subject", "detail", "summary", "resource", "target", "title", "reason_summary"):
            if name in result and isinstance(result[name], str) and result[name]:
                result[name] = _WITHHELD
        descriptor = fields.get("type") or fields.get("category") or fields.get("kind") or fields.get("control")
        if "title" in result and descriptor:
            result["title"] = str(descriptor)
        if "reason_codes" in fields:
            result["reason_summary"] = ", ".join(fields["reason_codes"])
        if protection:
            result["summary"] = f"{fields.get('control', 'Protection')}: {fields.get('mode', 'Unknown')} (event {fields['event_id']})"
    if "code" in fields and "score" in fields and "detail" in fields:
        # Keep generated detection labels/codes; excerpts may contain raw text.
        result["detail"] = _WITHHELD
    return result


def redact(value, key=""):
    if isinstance(value, Enum):
        return value
    if _SECRET_KEY.search(key):
        return "[REDACTED]" if value is not None else None
    if _key(key) in {_key(name) for name in _RAW_FIELDS} and value:
        if isinstance(value, dict):
            return {}
        return _WITHHELD
    if isinstance(value, dict):
        if _key(key) == "protectionevent":
            value = {name: item for name, item in value.items() if name in _PROTECTION_FIELDS}
        if _key(key) == "metadata":
            value = {name: item for name, item in value.items() if _key(str(name)) in {_key(n) for n in _METADATA_FIELDS}}
        return {name: redact(item, str(name)) for name, item in _shareable_fields(value).items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact(item) for item in value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        result = copy.copy(value)
        projected = _shareable_fields({field.name: getattr(value, field.name) for field in dataclasses.fields(value)})
        for field in dataclasses.fields(value):
            object.__setattr__(result, field.name, redact(projected[field.name], field.name))
        return result
    if isinstance(value, str):
        if value.lstrip().casefold().startswith("cmdline:"):
            return "[REDACTED: command-line resource]"
        value = _URL.sub(r"\1[REDACTED]@", value)
        value = _QUERY.sub(r"\1?[REDACTED]", value)
        value = _BEARER.sub(r"\1 [REDACTED]", value)
        return _ARGUMENT.sub(lambda match: match[1] + "[REDACTED]", value)
    return value
