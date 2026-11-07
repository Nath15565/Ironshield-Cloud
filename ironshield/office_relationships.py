"""Bounded, offline Office relationship inspection; never resolve XML entities or URLs."""
from __future__ import annotations

from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit
from xml.parsers import expat
import zipfile

from .models import DetectionReason


PART_LIMIT = 256 * 1024
TOTAL_LIMIT = 1024 * 1024
PART_COUNT_LIMIT = 64
RELATIONSHIP_LIMIT = 2048
PACKAGE_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
HYPERLINK_TYPES = {
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink",
}
LAUNCH_SUFFIXES = {
    ".exe", ".com", ".dll", ".scr", ".cpl", ".msi", ".msix", ".bat", ".cmd",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk", ".url", ".reg",
    ".wsf", ".wsh", ".dotm", ".docm", ".xlsm", ".xlam", ".pptm",
}


def ordinary_hyperlink(kind: str, target: str) -> bool:
    if kind not in HYPERLINK_TYPES or not target or "\\" in target:
        return False
    if any(ord(char) <= 32 or ord(char) == 127 for char in target):
        return False
    try:
        url = urlsplit(target)
        if url.scheme.casefold() == "mailto":
            return bool(url.path) and not url.netloc
        if url.scheme.casefold() not in {"http", "https"} or not url.hostname:
            return False
        if url.username is not None or url.password is not None:
            return False
        # Access also validates malformed port syntax. No host is contacted.
        _ = url.port
        path = unquote(url.path).rstrip(" .")
        return PurePosixPath(path).suffix.casefold() not in LAUNCH_SUFFIXES
    except ValueError:
        return False


def _parse_relationships(data: bytes) -> tuple[list[tuple[str, str]], str | None]:
    records: list[tuple[str, str]] = []
    depth = 0
    count = 0
    relationship_tag = ""
    parser = expat.ParserCreate(namespace_separator="}")

    def reject_declaration(*args):
        raise ValueError("DTD and entity declarations are not inspected")

    def start(name, attributes):
        nonlocal depth, count, relationship_tag
        depth += 1
        if depth == 1:
            if name not in {"Relationships", PACKAGE_NS + "}Relationships"}:
                raise ValueError("Unexpected relationship document root")
            relationship_tag = name.removesuffix("Relationships") + "Relationship"
            return
        if depth != 2 or name != relationship_tag:
            raise ValueError("Unexpected relationship element or nesting")
        count += 1
        if count > RELATIONSHIP_LIMIT:
            raise ValueError("Relationship record limit reached")
        mode = attributes.get("TargetMode", "Internal")
        if mode not in {"External", "Internal"}:
            raise ValueError("Unrecognized relationship target mode")
        if mode == "External":
            target = attributes.get("Target", "")
            if not target:
                raise ValueError("External relationship has no target")
            records.append((attributes.get("Type", ""), target))

    def end(name):
        nonlocal depth
        depth -= 1

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.StartDoctypeDeclHandler = reject_declaration
    parser.EntityDeclHandler = reject_declaration
    parser.ExternalEntityRefHandler = reject_declaration
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, ValueError, LookupError) as exc:
        # Retain earlier external evidence even if a later element is malformed.
        return records, str(exc)
    return records, None


def inspect_relationships(archive: zipfile.ZipFile) -> list[DetectionReason]:
    reasons: list[DetectionReason] = []
    ordinary = 0
    review = 0
    count = 0
    consumed = 0

    def gap(detail):
        reasons.append(DetectionReason("archive_office_relationship_limit", "Office relationship inspection limited", detail, 0))

    for info in archive.infolist():
        if not info.filename.casefold().endswith(".rels") or info.is_dir():
            continue
        count += 1
        if count > PART_COUNT_LIMIT:
            gap(f"Office relationship inspection stopped after {PART_COUNT_LIMIT} parts.")
            break
        if info.file_size > PART_LIMIT:
            gap(f"{info.filename}: relationship part exceeds {PART_LIMIT} bytes.")
            continue
        budget = min(PART_LIMIT, TOTAL_LIMIT - consumed)
        if budget <= 0 or info.file_size > budget:
            gap(f"Office relationship inspection exceeds the {TOTAL_LIMIT}-byte total budget.")
            break
        try:
            with archive.open(info, "r") as handle:
                data = handle.read(budget + 1)
            consumed += len(data)
            if len(data) > budget:
                gap(f"{info.filename}: relationship content exceeds its read budget.")
                continue
            records, error = _parse_relationships(data)
            for kind, target in records:
                if ordinary_hyperlink(kind, target):
                    ordinary += 1
                else:
                    review += 1
            if error:
                reasons.append(DetectionReason("archive_unreadable", "Office relationship could not be fully inspected",
                                               f"{info.filename}: {error}.", 0))
        except (KeyError, OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
            # A failing decompression/CRC check may already have consumed input.
            consumed += budget + 1
            reasons.append(DetectionReason("archive_unreadable", "Office relationship could not be inspected",
                                           f"{info.filename}: {exc}", 0))
    if ordinary:
        reasons.append(DetectionReason("office_hyperlink", "Office web or mail hyperlinks",
                                       f"Found {ordinary} external web/mail hyperlink(s). Links alone add no risk points; destinations were not contacted or verified.", 0))
    if review:
        reasons.append(DetectionReason("office_external_relationship", "Office external content or launch target",
                                       f"Found {review} external relationship(s) for content, an unknown relationship type, or a hyperlink with a non-routine target. Review before use; destinations were not contacted.", 28))
    return reasons
