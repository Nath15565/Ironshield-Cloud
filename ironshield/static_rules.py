from __future__ import annotations

import base64
import binascii
import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .models import DetectionReason
from .office_relationships import inspect_relationships
from .script_analysis import command_arguments, inspect_script


EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

SCRIPT_HOST_MARKERS = {
    "powershell",
    "pwsh",
    "wscript.shell",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "javascript",
    "vbscript",
}
SCRIPT_ACTION_MARKERS = {
    "encodedcommand",
    "-enc",
    "frombase64string",
    "invoke-expression",
    "iex",
    "downloadstring",
    "downloadfile",
    "start-process",
    "new-object net.webclient",
    "xmlhttp",
    "rundll32",
    "regsvr32",
}
SCRIPT_NETWORK_MARKERS = {
    "http://",
    "https://",
    "bitsadmin",
    "certutil",
    "curl ",
    "wget ",
    "ftp ",
}
LOLBIN_MARKERS = {
    "bitsadmin",
    "certutil",
    "forfiles",
    "installutil",
    "mshta",
    "msiexec",
    "regsvr32",
    "rundll32",
    "schtasks",
    "wmic",
}
OFFICE_SUFFIXES = {
    ".doc",
    ".docm",
    ".docx",
    ".dot",
    ".dotm",
    ".xls",
    ".xlsm",
    ".xlsx",
    ".xlam",
    ".ppt",
    ".pptm",
    ".pptx",
    ".potm",
    ".pps",
    ".ppsm",
}
OFFICE_AUTOEXEC_MARKERS = {
    "auto_open",
    "autoopen",
    "auto_close",
    "autoclose",
    "document_open",
    "documentopen",
    "workbook_open",
    "workbookopen",
    "presentation_open",
    "presentationopen",
}
PACKER_TEXT_MARKERS = {
    "upx!",
    "upx0",
    "upx1",
    "aspack",
    "mpress",
    "themida",
}
POWERSHELL_ENCODED_COMMAND_RE = re.compile(
    r"(?i)(?:\bencodedcommand\b|(?:^|[\s\"'])-enc(?:odedcommand)?\b)\s*[:=]?\s*[\"']?([A-Za-z0-9+/=]{16,})"
)
POWERSHELL_SHORT_ENCODED_COMMAND_RE = re.compile(
    r"(?i)(?:^|[\s\"'])-(?:e|ec)\s+[\"']?([A-Za-z0-9+/=]{16,})"
)
UNC_PATH_RE = re.compile(r"\\\\[a-z0-9._$ -]+\\[a-z0-9._$ -]+", re.IGNORECASE)


def _command_units(data: bytes, strings: list[str], suffix: str) -> list[str]:
    """Keep binary strings separate; join only explicit script line continuations."""
    script_suffixes = {".ps1", ".psm1", ".cmd", ".bat", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".wsh"}
    if suffix not in script_suffixes:
        return list(strings)
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = data.decode(encoding)
        if "\x00" in text:
            return list(strings)
    except UnicodeError:
        return list(strings)
    # Explicit continuations preserve same-command evidence without joining unrelated lines.
    text = re.sub(r"(?:`|\^)\r?\n", " ", text)
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith(("#", "//", "::"))]


def _marker_hits(text: str, markers: set[str]) -> list[str]:
    return sorted(marker for marker in markers if re.search(
        r"(?<![a-z0-9_])" + re.escape(marker) + (r"(?![a-z0-9_])" if marker[-1].isalnum() else ""), text,
    ))


def _lolbin_chain_markers(units: list[str]) -> list[str]:
    """Recognize bounded command syntax, not utility names elsewhere in a binary."""
    evidence: set[str] = set()
    for unit in units:
        tool, arguments = command_arguments(unit)
        if tool in LOLBIN_MARKERS:
            args = arguments.casefold()[:2048]
            remote = bool(re.search(r"https?://|\\\\[a-z0-9]", args))
            matched = (
                (tool == "certutil" and bool(re.search(r"-(?:urlcache|decode|decodehex)\b", args)))
                or (tool == "bitsadmin" and remote and bool(re.search(r"/(?:transfer|addfile)\b", args)))
                or (tool == "mshta" and (remote or "javascript:" in args or "vbscript:" in args))
                or (tool == "regsvr32" and remote and "/i:" in args)
                or (tool == "rundll32" and ("javascript:" in args or "vbscript:" in args or remote))
                or (tool == "msiexec" and remote and bool(re.search(r"/(?:i|package)\b", args)))
                or (tool == "wmic" and bool(re.search(r"\bprocess\s+call\s+create\b", args)))
                or (tool == "schtasks" and "/create" in args and "/tr" in args
                    and (remote or bool(_marker_hits(args, SCRIPT_HOST_MARKERS))))
                or (tool == "forfiles" and "/c" in args and bool(_marker_hits(args, SCRIPT_HOST_MARKERS))
                    and (remote or bool(_marker_hits(args, SCRIPT_ACTION_MARKERS))))
            )
            if matched:
                evidence.add(tool)
    return sorted(evidence)


@dataclass
class StaticRuleResult:
    reasons: list[DetectionReason] = field(default_factory=list)
    packer_markers: list[str] = field(default_factory=list)


def analyze_static_rules(data: bytes, name: str = "") -> StaticRuleResult:
    result = StaticRuleResult()
    lowered_data = data.lower()
    suffix = Path(name).suffix.casefold()
    if EICAR.lower() in lowered_data:
        result.reasons.append(
            DetectionReason(
                "known_signature_match",
                "Known signature match",
                "Matched offline signature rule eicar_test_file.",
                80,
            )
        )

    strings = _extract_strings(data)
    script = inspect_script(data, suffix)
    units = script.units if script is not None else _command_units(data, strings, suffix)
    if script is not None and script.limited:
        result.reasons.append(DetectionReason(
            "script_analysis_limit", "Script inspection incomplete",
            "Literal script analysis reached a size, command, or variable limit, could not decode the text, or found an unterminated string/comment. No script was executed.", 0,
        ))
    decoded_commands = [command for unit in units
                        for command in _decode_powershell_encoded_commands(
                            unit, allow_short=_allows_short_encoded_switch(unit))][:5]
    units += [line for command in decoded_commands for line in command.splitlines()]
    analysis_strings = strings + decoded_commands
    joined = "\n".join(analysis_strings).casefold()
    host_hits = sorted(marker for marker in SCRIPT_HOST_MARKERS if marker in joined)
    action_hits = sorted(marker for marker in SCRIPT_ACTION_MARKERS if marker in joined)
    network_hits = sorted(marker for marker in SCRIPT_NETWORK_MARKERS if marker in joined)
    lolbin_hits = sorted(marker for marker in LOLBIN_MARKERS if marker in joined)
    embedded_markers: list[str] = []
    script_suffixes = {".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".bat", ".cmd"}
    for unit in units:
        text = unit.casefold()
        unit_hosts = _marker_hits(text, SCRIPT_HOST_MARKERS)
        unit_actions = _marker_hits(text, SCRIPT_ACTION_MARKERS)
        unit_network = _marker_hits(text, SCRIPT_NETWORK_MARKERS)
        if (unit_hosts or suffix in script_suffixes) and (len(unit_actions) >= 2 or (unit_actions and unit_network)):
            embedded_markers = unit_hosts + unit_actions + unit_network
            break
    if embedded_markers or (script is not None and script.download_launch):
        markers = ", ".join(embedded_markers[:8])
        detail = ("A literal download output path is invoked by a later command in the same short script sequence. "
                  "This is a static heuristic, not proof of execution.") if script is not None and script.download_launch else (
                  f"One command-text unit contains script execution/download markers: {markers}. This is a static heuristic, not proof of execution.")
        result.reasons.append(
            DetectionReason(
                "embedded_script",
                "Embedded script behavior",
                detail,
                24,
            )
        )

    if decoded_commands:
        decoded_joined = "\n".join(decoded_commands).casefold()
        decoded_actions = sorted(marker for marker in SCRIPT_ACTION_MARKERS if marker in decoded_joined)
        decoded_networks = sorted(marker for marker in SCRIPT_NETWORK_MARKERS if marker in decoded_joined)
        markers = ", ".join((decoded_actions + decoded_networks)[:8]) or "decoded command text"
        score = 36 if decoded_actions or decoded_networks else 26
        result.reasons.append(
            DetectionReason(
                "powershell_encoded_payload",
                "PowerShell encoded command",
                f"Decoded PowerShell -EncodedCommand content contains {markers}.",
                score,
            )
        )

    chain_markers = _lolbin_chain_markers(units)
    if chain_markers:
        markers = ", ".join(chain_markers[:8])
        result.reasons.append(
            DetectionReason(
                "living_off_land_chain",
                "Living-off-the-land command chain",
                f"A command-text unit pairs a Windows utility with download, decode, or execution arguments: {markers}. Legitimate administration can also use these commands.",
                30,
            )
        )

    if suffix == ".lnk":
        if host_hits or lolbin_hits or network_hits:
            markers = ", ".join((host_hits + lolbin_hits + network_hits + action_hits)[:8])
            result.reasons.append(
                DetectionReason(
                    "shortcut_command_chain",
                    "Shortcut launches command chain",
                    f"Shortcut strings reference command or network launch behavior: {markers}.",
                    32,
                )
            )
        if UNC_PATH_RE.search(joined):
            result.reasons.append(
                DetectionReason(
                    "shortcut_remote_target",
                    "Shortcut remote target",
                    "Shortcut strings include a UNC path, which can be abused to launch remote payloads.",
                    20,
                )
            )

    result.reasons.extend(_office_document_reasons(data, suffix, joined))
    result.packer_markers = sorted(marker for marker in PACKER_TEXT_MARKERS if marker in joined)
    return result


def _extract_strings(data: bytes, min_length: int = 5, max_strings: int = 2000) -> list[str]:
    strings: list[str] = []
    strings.extend(_ascii_strings(data, min_length, max_strings))
    if len(strings) < max_strings:
        strings.extend(_utf16le_strings(data, min_length, max_strings - len(strings)))
    return strings[:max_strings]


def _ascii_strings(data: bytes, min_length: int, max_strings: int) -> list[str]:
    results: list[str] = []
    current = bytearray()
    for byte in data:
        if 32 <= byte <= 126:
            current.append(byte)
        else:
            if len(current) >= min_length:
                results.append(current.decode("ascii", errors="ignore"))
                if len(results) >= max_strings:
                    return results
            current.clear()
    if len(current) >= min_length and len(results) < max_strings:
        results.append(current.decode("ascii", errors="ignore"))
    return results


def _utf16le_strings(data: bytes, min_length: int, max_strings: int) -> list[str]:
    results: list[str] = []
    current: list[int] = []
    limit = len(data) - (len(data) % 2)
    for index in range(0, limit, 2):
        char = data[index]
        high = data[index + 1]
        if high == 0 and 32 <= char <= 126:
            current.append(char)
        else:
            if len(current) >= min_length:
                results.append(bytes(current).decode("ascii", errors="ignore"))
                if len(results) >= max_strings:
                    return results
            current.clear()
    if len(current) >= min_length and len(results) < max_strings:
        results.append(bytes(current).decode("ascii", errors="ignore"))
    return results


def _allows_short_encoded_switch(unit: str) -> bool:
    host, arguments = command_arguments(unit)
    return host in {"powershell", "pwsh"} and not re.search(r"(?i)(?:^|\s)-(?:file|f)(?:\s|$)", arguments)


def _decode_powershell_encoded_commands(text: str, max_commands: int = 5, *, allow_short: bool = False) -> list[str]:
    decoded: list[str] = []
    patterns = (POWERSHELL_ENCODED_COMMAND_RE, POWERSHELL_SHORT_ENCODED_COMMAND_RE) if allow_short else (POWERSHELL_ENCODED_COMMAND_RE,)
    for match in (match for pattern in patterns for match in pattern.finditer(text)):
        token = match.group(1).strip().strip("\"'")
        normalized = re.sub(r"[^A-Za-z0-9+/=]", "", token)
        if len(normalized) < 16:
            continue
        padding = (-len(normalized)) % 4
        normalized += "=" * padding
        try:
            raw = base64.b64decode(normalized, validate=True)
        except (binascii.Error, ValueError):
            continue
        command = _decode_command_bytes(raw)
        if command:
            decoded.append(command)
            if len(decoded) >= max_commands:
                break
    return decoded


def _decode_command_bytes(raw: bytes) -> str | None:
    for encoding in ("utf-16le", "utf-8", "utf-16be"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        stripped = "".join(char for char in text if char == "\n" or char == "\r" or char == "\t" or 32 <= ord(char) <= 126)
        if len(stripped.strip()) >= 4:
            return stripped.strip()
    return None


def inspect_office_container(archive: zipfile.ZipFile) -> list[DetectionReason]:
    names = [info.filename.casefold() for info in archive.infolist()]
    reasons = inspect_relationships(archive)
    if any(name.endswith("vbaproject.bin") for name in names):
        reasons.append(DetectionReason(
            "office_macro_container", "Office macro container",
            "Office document includes a VBA macro project or macro project marker.", 42,
        ))
    return reasons


def _office_document_reasons(data: bytes, suffix: str, joined: str) -> list[DetectionReason]:
    if suffix not in OFFICE_SUFFIXES and not data.startswith(b"PK"):
        return []
    reasons: list[DetectionReason] = []
    parsed_container = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            parsed_container = True
            reasons.extend(inspect_office_container(archive))
    except (OSError, zipfile.BadZipFile):
        pass
    if "vbaproject" in joined and not any(reason.code == "office_macro_container" for reason in reasons):
        reasons.append(
            DetectionReason(
                "office_macro_container",
                "Office macro container",
                "Office document includes a VBA macro project or macro project marker.",
                42,
            )
        )
    if not parsed_container and ("attachedtemplate" in joined and ("http://" in joined or "https://" in joined or "\\\\" in joined)):
        reasons.append(
            DetectionReason(
                "office_external_relationship",
                "Office external relationship",
                "Office document contains an attached external template marker; this is unstructured static evidence.",
                28,
            )
        )
    tokenized = set(_tokenize_markers(joined))
    autoexec_hits = OFFICE_AUTOEXEC_MARKERS & tokenized
    macro_launch_hits = set(_hits(joined, SCRIPT_ACTION_MARKERS))
    macro_launch_hits.update(_hits(joined, SCRIPT_HOST_MARKERS))
    macro_launch_hits.update(_hits(joined, LOLBIN_MARKERS))
    macro_launch_hits.update(_hits(joined, SCRIPT_NETWORK_MARKERS))
    if suffix in OFFICE_SUFFIXES and autoexec_hits and macro_launch_hits:
        markers = ", ".join(sorted(autoexec_hits | macro_launch_hits)[:8])
        reasons.append(
            DetectionReason(
                "office_autoexec_macro",
                "Office auto-run macro behavior",
                f"Office macro strings contain auto-run and execution markers: {markers}.",
                34,
            )
        )
    return reasons


def _hits(text: str, markers: set[str]) -> list[str]:
    return sorted(marker for marker in markers if marker in text)


def _tokenize_markers(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]+", text.casefold())
