from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .models import DownloadOriginChain, DownloadOriginLink, utc_now_iso


ZONE_NAMES = {
    0: "Local Machine",
    1: "Local Intranet",
    2: "Trusted Sites",
    3: "Internet",
    4: "Restricted Sites",
}
MAX_ZONE_STREAM_BYTES = 64 * 1024
MAX_FIELD_LENGTH = 4096
_RECOGNIZED_FIELDS = {
    "zoneid": "ZoneId",
    "hosturl": "HostUrl",
    "referrerurl": "ReferrerUrl",
    "lastwriterpackagefamilyname": "LastWriterPackageFamilyName",
    "appdefinedzoneid": "AppDefinedZoneId",
}
_SAFE_URL_SCHEMES = {"http", "https", "ftp", "file"}


@dataclass(frozen=True)
class DownloadOriginAnalysisResult:
    status: str
    detail: str
    chain: DownloadOriginChain | None = None
    warnings: list[str] = field(default_factory=list)
    source: str = ""


class DownloadOriginProvider:
    """Read-only, local parser for Windows download-origin metadata."""

    def __init__(self, max_stream_bytes: int = MAX_ZONE_STREAM_BYTES) -> None:
        self.max_stream_bytes = max(1024, min(int(max_stream_bytes), MAX_ZONE_STREAM_BYTES))

    def parse_file(
        self,
        path: Path,
        *,
        subject_path: str | None = None,
        analyzed_at: str | None = None,
    ) -> DownloadOriginAnalysisResult:
        fixture_path = Path(path)
        try:
            data = fixture_path.read_bytes()
        except OSError as exc:
            return DownloadOriginAnalysisResult(
                status="Failed",
                detail=f"Could not read download-origin fixture: {exc}",
                warnings=[str(exc)],
                source="fixture",
            )
        return self.parse_bytes(
            data,
            subject_path=subject_path or str(fixture_path),
            source="fixture",
            analyzed_at=analyzed_at,
        )

    def parse_bytes(
        self,
        data: bytes,
        *,
        subject_path: str,
        source: str = "fixture",
        analyzed_at: str | None = None,
    ) -> DownloadOriginAnalysisResult:
        warnings: list[str] = []
        payload = bytes(data or b"")
        if len(payload) > self.max_stream_bytes:
            payload = payload[: self.max_stream_bytes]
            warnings.append(f"Zone.Identifier content exceeded {self.max_stream_bytes} bytes and was truncated.")
        text, decode_warning = _decode_zone_stream(payload)
        if decode_warning:
            warnings.append(decode_warning)
        result = self.parse_text(
            text,
            subject_path=subject_path,
            source=source,
            analyzed_at=analyzed_at,
        )
        if not warnings:
            return result
        chain = result.chain
        if chain is not None:
            chain = replace(chain, parse_warnings=_dedupe([*warnings, *chain.parse_warnings]))
        return DownloadOriginAnalysisResult(
            status="Partial" if result.status == "Parsed" else result.status,
            detail=result.detail,
            chain=chain,
            warnings=_dedupe([*warnings, *result.warnings]),
            source=result.source,
        )

    def parse_text(
        self,
        text: str,
        *,
        subject_path: str,
        source: str = "fixture",
        analyzed_at: str | None = None,
    ) -> DownloadOriginAnalysisResult:
        fields, unknown_names, warnings = _parse_zone_fields(text)
        if not fields:
            detail = "Zone.Identifier data did not contain supported ZoneTransfer fields."
            return DownloadOriginAnalysisResult(
                status="Malformed",
                detail=detail,
                warnings=_dedupe(warnings or [detail]),
                source=source,
            )

        zone_id: int | None = None
        zone_text = fields.get("ZoneId", "").strip()
        if zone_text:
            try:
                zone_id = int(zone_text, 10)
            except ValueError:
                warnings.append(f"ZoneId was not an integer: {zone_text[:64]}")
        else:
            warnings.append("ZoneId was missing from Zone.Identifier metadata.")
        zone_name = ZONE_NAMES.get(zone_id, f"Unknown ({zone_id})" if zone_id is not None else "Unknown")
        if zone_id is not None and zone_id not in ZONE_NAMES:
            warnings.append(f"ZoneId {zone_id} is not a recognized predefined Windows URL zone.")

        host_url, origin_host, host_warnings = sanitize_origin_url(fields.get("HostUrl"), "HostUrl")
        referrer_url, referrer_host, referrer_warnings = sanitize_origin_url(
            fields.get("ReferrerUrl"), "ReferrerUrl"
        )
        warnings.extend(host_warnings)
        warnings.extend(referrer_warnings)
        last_writer = _bounded_text(fields.get("LastWriterPackageFamilyName"))
        path_context = classify_path_context(subject_path)
        links = _origin_links(
            zone_id,
            zone_name,
            host_url,
            referrer_url,
            last_writer,
            path_context,
        )
        risk_score = 15 if zone_id == 4 else 10 if zone_id == 3 else 0
        severity = "Low" if risk_score else "Clean"
        confidence = "strong" if zone_id is not None else "contextual"
        summary = _origin_summary(subject_path, zone_name, origin_host, referrer_host, path_context)
        safe_fields: dict[str, str] = {}
        if zone_text:
            safe_fields["ZoneId"] = zone_text[:64]
        if host_url:
            safe_fields["HostUrl"] = host_url
        if referrer_url:
            safe_fields["ReferrerUrl"] = referrer_url
        if last_writer:
            safe_fields["LastWriterPackageFamilyName"] = last_writer
        app_zone = _bounded_text(fields.get("AppDefinedZoneId"))
        if app_zone:
            safe_fields["AppDefinedZoneId"] = app_zone
        chain = DownloadOriginChain(
            subject_path=str(subject_path),
            analyzed_at=analyzed_at or utc_now_iso(),
            source=source,
            zone_id=zone_id,
            zone_name=zone_name,
            host_url=host_url,
            referrer_url=referrer_url,
            origin_host=origin_host,
            referrer_host=referrer_host,
            last_writer_package_family_name=last_writer,
            path_context=path_context,
            links=links,
            summary=summary,
            confidence=confidence,
            severity=severity,
            risk_score=risk_score,
            parse_warnings=_dedupe(warnings),
            raw_reference={
                "stream_name": "Zone.Identifier",
                "fields": safe_fields,
                "unknown_field_names": sorted(unknown_names, key=str.casefold),
            },
            metadata={
                "parser": "ironshield.download_origin",
                "privacy_redaction": "URL credentials, query strings, and fragments are not retained.",
            },
        )
        status = "Partial" if warnings else "Parsed"
        return DownloadOriginAnalysisResult(
            status=status,
            detail=summary,
            chain=chain,
            warnings=_dedupe(warnings),
            source=source,
        )

    def analyze_path(self, path: Path) -> DownloadOriginAnalysisResult:
        target = Path(path)
        if not target.exists():
            return DownloadOriginAnalysisResult(
                status="Missing file",
                detail=f"The target file does not exist: {target}",
                source="Zone.Identifier",
            )
        if os.name != "nt":
            return DownloadOriginAnalysisResult(
                status="Unsupported",
                detail="Live Zone.Identifier collection is supported on Windows; fixture parsing remains available.",
                source="Zone.Identifier",
            )
        stream_path = f"{target}:Zone.Identifier"
        try:
            with open(stream_path, "rb") as handle:
                data = handle.read(self.max_stream_bytes + 1)
        except FileNotFoundError:
            return DownloadOriginAnalysisResult(
                status="Not present",
                detail="No Zone.Identifier alternate data stream was present.",
                source="Zone.Identifier",
            )
        except PermissionError as exc:
            return DownloadOriginAnalysisResult(
                status="Permission limited",
                detail=f"Zone.Identifier could not be read: {exc}",
                warnings=[str(exc)],
                source="Zone.Identifier",
            )
        except OSError as exc:
            return DownloadOriginAnalysisResult(
                status="Failed",
                detail=f"Zone.Identifier could not be read: {exc}",
                warnings=[str(exc)],
                source="Zone.Identifier",
            )
        return self.parse_bytes(
            data,
            subject_path=str(target),
            source="Zone.Identifier",
        )


def inherited_archive_origin(
    parent: DownloadOriginChain,
    member_path: str,
    *,
    analyzed_at: str | None = None,
) -> DownloadOriginChain:
    ancestors = _dedupe([*parent.archive_ancestors, parent.subject_path])
    archive_link = DownloadOriginLink(
        kind="archive_parent",
        value=parent.subject_path,
        detail="This virtual archive member inherits origin context from its containing archive; extraction behavior can vary.",
        confidence="contextual",
    )
    inherited_links = [
        link
        for link in parent.links
        if link.kind in {"zone_metadata", "source_url", "referrer_url", "last_writer"}
    ]
    member_name = _display_name(member_path)
    parent_name = _display_name(parent.subject_path)
    source_detail = f"; source host {parent.origin_host}" if parent.origin_host else ""
    summary = (
        f"Archive member {member_name} inherits {parent.zone_name} origin context from {parent_name}{source_detail}."
    )
    return DownloadOriginChain(
        subject_path=member_path,
        analyzed_at=analyzed_at or parent.analyzed_at,
        source="archive_inheritance",
        zone_id=parent.zone_id,
        zone_name=parent.zone_name,
        host_url=parent.host_url,
        referrer_url=parent.referrer_url,
        origin_host=parent.origin_host,
        referrer_host=parent.referrer_host,
        last_writer_package_family_name=parent.last_writer_package_family_name,
        path_context=parent.path_context,
        archive_ancestors=ancestors,
        links=[*inherited_links, archive_link],
        summary=summary,
        confidence="contextual",
        severity=parent.severity,
        risk_score=parent.risk_score,
        parse_warnings=list(parent.parse_warnings),
        raw_reference={
            "inherited_from": parent.subject_path,
            "stream_name": "Zone.Identifier",
            "fields": dict(parent.raw_reference.get("fields", {})),
        },
        metadata={
            "inherited": True,
            "limitation": "Archive origin context does not prove the member was extracted or executed.",
        },
    )


def attach_inherited_origin(children: list[Any], parent: DownloadOriginChain) -> None:
    """Attach provenance to ScanFinding-like children without importing scanner internals."""

    for child in children:
        child_origin = inherited_archive_origin(parent, str(getattr(child, "display_path", "")))
        setattr(child, "download_origin", child_origin)
        grandchildren = getattr(child, "children", [])
        if isinstance(grandchildren, list) and grandchildren:
            attach_inherited_origin(grandchildren, child_origin)


def sanitize_origin_url(value: str | None, field_name: str = "URL") -> tuple[str | None, str | None, list[str]]:
    text = _bounded_text(value)
    if not text:
        return None, None, []
    warnings: list[str] = []
    try:
        parsed = urlsplit(text)
    except ValueError:
        return None, None, [f"{field_name} was malformed and was not retained."]
    scheme = parsed.scheme.casefold()
    if scheme not in _SAFE_URL_SCHEMES:
        label = scheme or "unknown"
        return f"{label}:[redacted]", None, [f"{field_name} used unsupported scheme {label}; its value was redacted."]
    host = (parsed.hostname or "").casefold() or None
    if scheme != "file" and host is None:
        return None, None, [f"{field_name} did not contain a valid host and was not retained."]
    if parsed.username is not None or parsed.password is not None:
        warnings.append(f"{field_name} credentials were redacted.")
    if parsed.query:
        warnings.append(f"{field_name} query string was redacted.")
    if parsed.fragment:
        warnings.append(f"{field_name} fragment was redacted.")
    try:
        port = parsed.port
    except ValueError:
        return None, host, [f"{field_name} contained an invalid port and was not retained."]
    if host is None:
        netloc = ""
    else:
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc += f":{port}"
    sanitized = urlunsplit((scheme, netloc, parsed.path[:MAX_FIELD_LENGTH], "", ""))
    return sanitized, host, warnings


def classify_path_context(path: str) -> str | None:
    normalized = str(path or "").replace("/", "\\").casefold()
    if re.search(r"(?:^|\\)downloads(?:\\|$)", normalized):
        return "Downloads folder"
    if "\\inetcache\\" in normalized or "\\temporary internet files\\" in normalized:
        return "Browser cache"
    if "\\appdata\\local\\" in normalized and any(
        marker in normalized for marker in ("\\edge\\user data\\", "\\chrome\\user data\\", "\\firefox\\profiles\\")
    ) and "\\cache" in normalized:
        return "Browser cache"
    if re.search(r"(?:^|\\)desktop(?:\\|$)", normalized):
        return "Desktop"
    if "\\appdata\\local\\temp\\" in normalized or "\\windows\\temp\\" in normalized:
        return "Temporary folder"
    return None


def zone_identifier_cache_token(path: Path) -> str:
    if os.name != "nt":
        return "unsupported"
    try:
        stat = os.stat(f"{Path(path)}:Zone.Identifier")
    except FileNotFoundError:
        return "not-present"
    except OSError:
        return "unavailable"
    return f"{stat.st_size}:{stat.st_mtime_ns}"


def _parse_zone_fields(text: str) -> tuple[dict[str, str], set[str], list[str]]:
    fields: dict[str, str] = {}
    unknown_names: set[str] = set()
    warnings: list[str] = []
    section = ""
    saw_zone_transfer = False
    for line_number, raw_line in enumerate(str(text or "").replace("\x00", "").splitlines(), start=1):
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().casefold()
            saw_zone_transfer = saw_zone_transfer or section == "zonetransfer"
            continue
        if "=" not in line:
            warnings.append(f"Ignored malformed Zone.Identifier line {line_number}.")
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        canonical = _RECOGNIZED_FIELDS.get(key.casefold())
        if section not in {"", "zonetransfer"}:
            unknown_names.add(key[:128])
            continue
        if canonical is None:
            unknown_names.add(key[:128])
            continue
        if canonical in fields:
            warnings.append(f"Duplicate {canonical} field; the last value was used.")
        fields[canonical] = _bounded_text(value) or ""
    if not saw_zone_transfer:
        warnings.append("ZoneTransfer section header was missing; supported fields were parsed conservatively.")
    return fields, unknown_names, warnings


def _decode_zone_stream(data: bytes) -> tuple[str, str | None]:
    if not data:
        return "", "Zone.Identifier content was empty."
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), None
        except UnicodeDecodeError:
            return data.decode("utf-16", errors="replace"), "Zone.Identifier contained invalid UTF-16 text."
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return data.decode("utf-8-sig", errors="replace"), "Zone.Identifier contained invalid UTF-8 text."


def _origin_links(
    zone_id: int | None,
    zone_name: str,
    host_url: str | None,
    referrer_url: str | None,
    last_writer: str | None,
    path_context: str | None,
) -> list[DownloadOriginLink]:
    links: list[DownloadOriginLink] = []
    if zone_id is not None:
        links.append(
            DownloadOriginLink(
                kind="zone_metadata",
                value=f"ZoneId={zone_id}",
                detail=f"Windows labeled the file with the {zone_name} URL security zone.",
                confidence="strong",
            )
        )
    if host_url:
        links.append(
            DownloadOriginLink(
                kind="source_url",
                value=host_url,
                detail="Zone.Identifier records this sanitized source URL; IronShield does not contact it.",
                confidence="strong",
            )
        )
    if referrer_url:
        links.append(
            DownloadOriginLink(
                kind="referrer_url",
                value=referrer_url,
                detail="Zone.Identifier records this sanitized referring URL; it is context, not attribution.",
                confidence="contextual",
            )
        )
    if last_writer:
        links.append(
            DownloadOriginLink(
                kind="last_writer",
                value=last_writer,
                detail="Windows metadata names the last writer package family; this may not identify the original downloader.",
                confidence="contextual",
            )
        )
    if path_context:
        links.append(
            DownloadOriginLink(
                kind="storage_context",
                value=path_context,
                detail="The current path matches a common download or staging location; location alone does not prove origin.",
                confidence="weak",
            )
        )
    return links


def _origin_summary(
    subject_path: str,
    zone_name: str,
    origin_host: str | None,
    referrer_host: str | None,
    path_context: str | None,
) -> str:
    name = _display_name(subject_path)
    parts = [f"{name} has {zone_name} download-origin metadata"]
    if origin_host:
        parts.append(f"source host {origin_host}")
    if referrer_host:
        parts.append(f"referrer host {referrer_host}")
    if path_context:
        parts.append(f"current location: {path_context}")
    return "; ".join(parts) + "."


def _display_name(path: str) -> str:
    normalized = str(path or "").replace("\\", "/").rstrip("/")
    return normalized.rsplit("/", 1)[-1] or str(path or "file")


def _bounded_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
    return text[:MAX_FIELD_LENGTH] or None


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if str(value).strip()))
