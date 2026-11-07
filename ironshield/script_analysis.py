"""Bounded, literal-only script inspection. Never evaluates or executes input."""
from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass, field

MAX_CHARS = 256 * 1024
MAX_COMMANDS = 4096
MAX_COMMAND_CHARS = 8192
MAX_VARIABLES = 128
MAX_FLOW_DISTANCE = 32


@dataclass
class ScriptAnalysis:
    units: list[str] = field(default_factory=list)
    download_launch: bool = False
    limited: bool = False


def tokens(text: str) -> list[tuple[str, bool]]:
    """Keep quoted strings atomic; reject incomplete quotes and mixed tokens."""
    result = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        quoted = text[pos] in "\"'"
        if quoted:
            quote = text[pos]
            end = text.find(quote, pos + 1)
            if end < 0 or (end + 1 < len(text) and not text[end + 1].isspace()):
                return []
            result.append((text[pos + 1:end], True))
            pos = end + 1
        else:
            end = pos
            while end < len(text) and not text[end].isspace():
                end += 1
            result.append((text[pos:end], False))
            pos = end
    return result


def command_arguments(unit: str, depth: int = 0) -> tuple[str, str]:
    """Recognize command position and common explicit shell wrappers."""
    parts = tokens(unit.strip().lstrip("@"))
    if not parts or depth > 2:
        return "", ""
    if parts[0][0] in {"&", ".", "call"}:
        parts = parts[1:]
    if not parts:
        return "", ""
    head = ntpath.basename(parts[0][0]).casefold()
    if head.endswith(".exe"):
        head = head[:-4]
    # A quoted whole command is one string, not a command with arguments.
    if not re.fullmatch(r"[a-z0-9_-]+", head):
        return "", ""
    args = parts[1:]
    if head in {"cmd", "powershell", "pwsh"}:
        switches = {"/c", "/k"} if head == "cmd" else {"-command", "-c"}
        for i, (arg, _) in enumerate(args):
            if arg.casefold() in switches and i + 1 < len(args):
                rest = args[i + 1:]
                nested = rest[0][0] if len(rest) == 1 and rest[0][1] else " ".join(
                    '"' + value + '"' if quoted else value for value, quoted in rest)
                return command_arguments(nested, depth + 1)
    return head, " ".join(value for value, _ in args)


def _statements(text: str, batch: bool, result: ScriptAnalysis):
    """Split outside quotes; remove PS comments without joining surrounding code."""
    quote = ""
    block = False
    current: list[str] = []
    pos = 0
    while pos < len(text):
        char = text[pos]
        pair = text[pos:pos + 2]
        if block:
            if pair == "#>":
                block = False
                pos += 2
            else:
                pos += 1
            continue
        if not quote and not batch and pair == "<#":
            current.append(" ")
            block = True
            pos += 2
            continue
        if not quote and not batch and pair in {"@'", '@"'} and re.match(r"@[\"'][ \t]*\n", text[pos:]):
            # Here-string contents are data, including their quotes and comment markers.
            end = re.search(r"(?m)^" + re.escape(pair[1]) + r"@[ \t]*(?:\n|$)", text[pos + 2:])
            yield "__literal_block__"
            current = []
            if end is None:
                result.limited = True
                return
            pos += 2 + end.end()
            continue
        if not quote and not batch and char == "#":
            end = text.find("\n", pos)
            pos = len(text) if end < 0 else end
            continue
        escape = "^" if batch else "`"
        if char == escape and pos + 1 < len(text):
            if text[pos + 1] == "\n":
                current.append(" ")
                pos += 2
                continue
            # Preserve other escapes as unsupported syntax; never manufacture commands.
            current.extend(text[pos:pos + 2])
            pos += 2
            continue
        if char in (('"',) if batch else ('"', "'")):
            if quote == char:
                quote = ""
            elif not quote:
                quote = char
        separator = not quote and char in {"\n", "&" if batch else ";"}
        if separator:
            yield "".join(current).strip()
            current = []
            if batch and char == "&":
                # cmd expands percent variables for a compound line before its commands run.
                yield "__batch_boundary__"
        else:
            current.append(char)
        pos += 1
    if quote or block:
        result.limited = True
    elif current:
        yield "".join(current).strip()


def _literal_path(value: str) -> str | None:
    if not value or value.startswith("-") or re.search(r"[$%!*?`^{}()|<>\r\n]", value) or "://" in value:
        return None
    return ntpath.normpath(value.replace("/", "\\")).casefold()


def _download_path(parts: list[tuple[str, bool]]) -> str | None:
    uri = None
    output = None
    index = 1
    while index < len(parts):
        value = parts[index][0]
        flag = value.casefold()
        if flag == "-usebasicparsing":
            index += 1
            continue
        if flag in {"-uri", "-outfile"} and index + 1 < len(parts):
            argument = parts[index + 1][0]
            if flag == "-uri" and uri is None:
                uri = argument
            elif flag == "-outfile" and output is None:
                output = argument
            else:
                return None
            index += 2
            continue
        if not value.startswith("-") and uri is None:
            uri = value
            index += 1
            continue
        return None
    if uri and output and re.fullmatch(r"https?://[^\s]+", uri, re.I):
        return _literal_path(output)
    return None


def inspect_script(data: bytes, suffix: str) -> ScriptAnalysis | None:
    if suffix not in {".ps1", ".psm1", ".cmd", ".bat"}:
        return None
    result = ScriptAnalysis()
    # Bound decoding as well as parsing. Oversized input retains only complete lines.
    clipped = len(data) > MAX_CHARS * 2 + 2
    raw = data[:MAX_CHARS * 2 + 2]
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = raw.decode(encoding)
    except UnicodeError:
        return ScriptAnalysis(limited=True)
    if "\x00" in text:
        return ScriptAnalysis(limited=True)
    if clipped or len(text) > MAX_CHARS:
        text = text[:MAX_CHARS].rsplit("\n", 1)[0] if "\n" in text[:MAX_CHARS] else ""
        result.limited = True
    text = text.replace("\r\n", "\n")
    batch = suffix in {".cmd", ".bat"}
    variables: dict[str, str] = {}
    downloads: dict[str, int] = {}
    batch_depth = 0
    for index, unit in enumerate(_statements(text, batch, result)):
        if index >= MAX_COMMANDS:
            result.limited = True
            break
        if len(unit) > MAX_COMMAND_CHARS:
            result.limited = True
            variables.clear()
            downloads.clear()
            continue
        if not unit or unit.startswith(("::", "#")) or (batch and re.match(r"@?rem(?:\s|$)", unit, re.I)):
            continue
        if batch:
            unit = unit.lstrip("@")
            if unit == "__batch_boundary__":
                variables.clear()
                continue
            syntax = re.sub(r'"[^"]*"', '', unit)
            in_block = batch_depth > 0 or "(" in syntax or ")" in syntax
            batch_depth = max(0, batch_depth + syntax.count("(") - syntax.count(")"))
            if in_block:
                variables.clear()
                result.units.append(unit)
                continue
            assignment = re.fullmatch(r'set\s+(?:"([a-z_][\w]*)=([^"\r\n]*)"|([a-z_][\w]*)=([^"\r\n]*))', unit, re.I)
            if assignment:
                key = (assignment[1] or assignment[3]).casefold()
                value = assignment[2] if assignment[1] else assignment[4]
                variables.pop(key, None)
                if value and not re.search(r"[%!^&|<>()]", value):
                    if len(variables) >= MAX_VARIABLES:
                        result.limited = True
                        variables.clear()
                    else:
                        variables[key] = value
                continue
            # Scope changes, control flow and complex assignments invalidate literal state.
            if re.match(r"(?:set|setlocal|endlocal|if|for|goto|call|exit|shift)\b|:", unit, re.I) or re.search(r"[()|<>]", unit):
                variables.clear()
            unit = re.sub(r"%([a-z_][\w]*)%", lambda m: variables.get(m[1].casefold(), m[0]), unit, flags=re.I)
            result.units.append(unit)
            continue
        parts = tokens(unit)
        # Literal assignments (including multiline strings) are data, not invocations.
        if re.fullmatch(r'''\$[a-z_][\w]*\s*=\s*(?:'[^']*'|"[^"$`]*")''', unit, re.I | re.S):
            downloads.clear()
            continue
        # Only standalone commands support flow. No block, pipeline or dynamic expression inference.
        if not parts or re.search(r"[$`{}()|<>]", unit):
            downloads.clear()
            result.units.append(unit)
            continue
        head = parts[0][0].casefold()
        if head in {"write-host", "write-output", "echo"} or parts[0][1]:
            continue
        result.units.append(unit)
        downloads = {path: at for path, at in downloads.items() if index - at <= MAX_FLOW_DISTANCE}
        if head == "invoke-webrequest":
            path = _download_path(parts)
            downloads.clear()
            if path:
                downloads[path] = index
            continue
        target = None
        if head in {"&", "."} and len(parts) > 1:
            target = parts[1][0]
        elif head == "start-process" and len(parts) > 1:
            target = parts[2][0] if parts[1][0].casefold() == "-filepath" and len(parts) > 2 else parts[1][0]
        elif head.startswith(("./", ".\\")):
            target = parts[0][0]
        if target and _literal_path(target) in downloads:
            result.download_launch = True
        # Unknown intervening commands could change files, aliases, scope or working directory.
        downloads.clear()
    return result
