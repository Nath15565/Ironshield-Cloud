from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from .evidence import EvidenceItem, EvidenceLink, normalize_path, normalize_subject, extract_paths_from_command
from .identity import process_key, sha256


CONFIDENCES = {"exact", "strong", "contextual", "weak"}


def correlate_evidence(items: Iterable[EvidenceItem], *, changed_ids: set[str] | None = None,
                       existing_links: Iterable[EvidenceLink] = ()) -> list[EvidenceLink]:
    evidence = list(items)
    existing_links = list(existing_links)
    if any(link.identity_version != 2 for link in existing_links):
        changed_ids = None  # Rebuild legacy relationships once, using the new rules.
    links: dict[tuple[str, str, str], EvidenceLink] = {}
    if changed_ids is not None:
        present = {item.id for item in evidence}
        for link in existing_links:
            endpoints = {link.source_evidence_id, link.target_evidence_id}
            if endpoints <= present and not endpoints & changed_ids:
                links[(link.source_evidence_id, link.target_evidence_id, link.relationship)] = link
    # Only compare records sharing a relevant identity/reference. Names and
    # generic subjects no longer create all-to-all evidence neighborhoods.
    buckets: dict[tuple, list[int]] = {}
    item_keys = [_candidate_keys(item) for item in evidence]
    for index, keys in enumerate(item_keys):
        for key in keys:
            buckets.setdefault(key, []).append(index)
    for index, left in enumerate(evidence):
        if changed_ids is not None and left.id not in changed_ids:
            continue
        candidates = {other for key in item_keys[index] for other in buckets[key] if other != index}
        for other in sorted(candidates):
            right = evidence[other]
            if other < index and (changed_ids is None or right.id in changed_ids):
                continue
            if left.type.casefold() == right.type.casefold() == "filechange":
                continue
            first, second = (left, right) if index < other else (right, left)
            for link in _links_for_pair(first, second):
                key = (link.source_evidence_id, link.target_evidence_id, link.relationship)
                links.setdefault(key, link)
    return sorted(links.values(), key=lambda item: (item.source_evidence_id, item.relationship, item.target_evidence_id))


def _candidate_keys(item: EvidenceItem) -> set[tuple]:
    keys: set[tuple] = set()
    content = sha256(item.metadata.get("sha256"))
    if content:
        keys.add(("hash", content))
    paths = {_path_value(item)}
    if _is_defender_control(item):
        paths.update(_defender_paths(item))
    ancestors = item.metadata.get("normalized_archive_ancestors", [])
    if isinstance(ancestors, list):
        paths.update(normalize_path(str(value)) for value in ancestors)
    paths.update(extract_paths_from_command(_metadata_value(item, "command") or _metadata_value(item, "command_line")))
    keys.update(("path", path) for path in paths if path)
    for parent in (False, True):
        identity = process_key(item.metadata, parent=parent)
        if identity:
            keys.add(("process", *identity))
    endpoint = normalize_subject(_metadata_value(item, "endpoint"))
    if endpoint:
        keys.add(("endpoint", endpoint))
    if (item.type.casefold() == "posturechange" or str(item.metadata.get("event_id")) == "5007"
            or str(item.metadata.get("control", "")).casefold() == "defenderconfig"):
        keys.add(("posture-defender-config",))
    return keys


def related_links(evidence_id: str, links: Iterable[EvidenceLink]) -> list[EvidenceLink]:
    return [
        link
        for link in links
        if link.source_evidence_id == evidence_id or link.target_evidence_id == evidence_id
    ]


def _links_for_pair(left: EvidenceItem, right: EvidenceItem) -> list[EvidenceLink]:
    links: list[EvidenceLink] = []
    links.extend(_posture_defender_config_links(left, right))
    left_hash = sha256(left.metadata.get("sha256"))
    right_hash = sha256(right.metadata.get("sha256"))
    if left_hash and right_hash and left_hash == right_hash:
        links.append(_link(left, right, "same_hash", "exact", "Both evidence items reference the same SHA-256 hash."))
    left_path = _path_value(left)
    right_path = _path_value(right)
    defender_path_links = _defender_path_links(left, right)
    links.extend(defender_path_links)
    origin_links = _download_origin_links(left, right)
    links.extend(origin_links)
    if left_path and right_path and left_path == right_path and not defender_path_links and not origin_links:
        relationship = "path_content_changed" if left_hash and right_hash and left_hash != right_hash else "same_path"
        links.append(_link(left, right, relationship, "contextual",
            "The same path was observed with different SHA-256 hashes; these are different file contents."
            if relationship == "path_content_changed" else
            "Both records reference the same path. Path equality does not establish identical file contents or execution."))
    if _is_process(left) and left_path and left_path == right_path and not defender_path_links:
        links.append(_link(left, right, "process_executable_path", "contextual", "Process executable path matches; this does not identify the bytes present at a different observation time."))
    if _is_process(right) and left_path and left_path == right_path and not defender_path_links:
        links.append(_link(right, left, "process_executable_path", "contextual", "Process executable path matches; this does not identify the bytes present at a different observation time."))
    if _command_mentions_path(left, right_path):
        links.append(_link(left, right, "startup_command_path", "strong", "A command line or startup value references the other evidence path."))
    if _command_mentions_path(right, left_path):
        links.append(_link(right, left, "startup_command_path", "strong", "A command line or startup value references the other evidence path."))
    if _parent_child(left, right):
        links.append(_link(left, right, "process_parent_child", "strong", "The recorded parent process instance matches by host and GUID or PID plus creation time."))
    if _parent_child(right, left):
        links.append(_link(right, left, "process_parent_child", "strong", "The recorded parent process instance matches by host and GUID or PID plus creation time."))
    if process_key(left.metadata) and process_key(left.metadata) == process_key(right.metadata):
        links.append(_link(left, right, "same_process_instance", "strong", "Both records identify the same host and process GUID or PID plus creation time. This does not imply independent corroboration."))
    left_endpoint = _metadata_value(left, "endpoint")
    right_endpoint = _metadata_value(right, "endpoint")
    if left_endpoint and right_endpoint and normalize_subject(left_endpoint) == normalize_subject(right_endpoint):
        links.append(_link(left, right, "same_endpoint", "strong", "Both evidence items reference the same remote endpoint."))
    return links


_POSTURE_DEFENDER_SETTING_ALIASES = {
    "defender.antivirus_enabled": {"antivirusenabled", "disableantispyware"},
    "defender.real_time_protection": {"realtimeprotectionenabled", "disablerealtimemonitoring"},
    "defender.cloud_protection": {"mapsreporting", "spynetreporting", "disableblockatfirstseen"},
    "defender.behavior_monitoring": {"behaviormonitorenabled", "disablebehaviormonitoring"},
    "defender.tamper_protection": {"istamperprotected", "tamperprotection"},
    "defender.exclusions.paths": {"exclusionpath", "paths"},
    "defender.exclusions.extensions": {"exclusionextension", "extensions"},
    "defender.exclusions.processes": {"exclusionprocess", "processes"},
}


def _posture_defender_config_links(left: EvidenceItem, right: EvidenceItem) -> list[EvidenceLink]:
    if left.type.casefold() == "posturechange":
        posture, defender = left, right
    elif right.type.casefold() == "posturechange":
        posture, defender = right, left
    else:
        return []
    if str(defender.metadata.get("control", "")).casefold() != "defenderconfig" and str(
        defender.metadata.get("event_id", "")
    ) != "5007":
        return []
    setting_id = str(posture.metadata.get("setting_id", "")).casefold()
    aliases = _POSTURE_DEFENDER_SETTING_ALIASES.get(setting_id)
    if not aliases:
        return []
    target = re.sub(r"[^a-z0-9]", "", str(defender.metadata.get("target", "")).casefold())
    identity_match = target in aliases
    if setting_id.startswith("defender.exclusions."):
        family = setting_id.rsplit(".", 1)[-1]
        full_values = " ".join(
            str(defender.metadata.get(key, "")).replace("/", "\\").casefold()
            for key in ("old_value", "new_value")
        )
        identity_match = f"\\exclusions\\{family}\\" in full_values or full_values.rstrip().endswith(
            f"\\exclusions\\{family}"
        )
    if not identity_match:
        return []
    distance = _observed_distance_seconds(posture.observed_at, defender.observed_at)
    if distance is None or distance > 15 * 60:
        return []
    return [
        _link(
            defender,
            posture,
            "defender_config_posture_change",
            "contextual",
            "Microsoft Defender event 5007 names the same normalized setting within 15 minutes of the posture change. This is timing and identity correlation, not process or user attribution.",
        )
    ]


def _link(left: EvidenceItem, right: EvidenceItem, relationship: str, confidence: str, explanation: str) -> EvidenceLink:
    if confidence not in CONFIDENCES:
        confidence = "contextual"
    return EvidenceLink(
        source_evidence_id=left.id,
        target_evidence_id=right.id,
        relationship=relationship,
        confidence=confidence,
        explanation=explanation,
        identity_version=2,
    )


def _metadata_value(item: EvidenceItem, key: str) -> str:
    value = item.metadata.get(key)
    if value is None:
        return ""
    return str(value).strip()


def _path_value(item: EvidenceItem) -> str:
    for key in (
        "normalized_path",
        "path",
        "display_path",
        "normalized_resolved_path",
        "resolved_path",
        "normalized_executable_path",
        "executable_path",
        "normalized_process_path",
        "process_path",
    ):
        value = _metadata_value(item, key)
        if value:
            normalized = normalize_path(value)
            if _looks_like_path(normalized):
                return normalized
    if re.search(r"[A-Za-z]:\\|\\\\", item.subject):
        return normalize_path(item.subject)
    return ""


def _command_mentions_path(item: EvidenceItem, normalized_path: str) -> bool:
    if not normalized_path:
        return False
    command = _metadata_value(item, "command") or _metadata_value(item, "command_line")
    if not command:
        return False
    return normalized_path in extract_paths_from_command(command)


def _parent_child(parent: EvidenceItem, child: EvidenceItem) -> bool:
    identity = process_key(parent.metadata)
    return bool(identity and identity == process_key(child.metadata, parent=True))


def _process_name(item: EvidenceItem) -> str:
    value = _metadata_value(item, "process_name") or _metadata_value(item, "name")
    if not value and _is_process(item) and not _looks_like_path(item.subject):
        value = item.subject
    return normalize_subject(value)


def _is_process(item: EvidenceItem) -> bool:
    return item.type.casefold() == "process"


def _defender_path_links(left: EvidenceItem, right: EvidenceItem) -> list[EvidenceLink]:
    links: list[EvidenceLink] = []
    right_path = _path_value(right)
    if _is_defender_control(left) and not _is_defender_control(right) and right_path:
        process_path, target_path = _defender_paths(left)
        if process_path and process_path == right_path:
            relationship, explanation = _defender_change_link(
                "defender_process_path",
                left,
                right,
                "The Defender control event directly references the other evidence item's process path.",
                "The file-change path matches the process path named in the Defender event; this is correlation, not proof that the process caused the change.",
            )
            links.append(
                _link(
                    left,
                    right,
                    relationship,
                    "strong",
                    explanation,
                )
            )
        if target_path and target_path == right_path:
            relationship, explanation = _defender_change_link(
                "defender_target_path",
                left,
                right,
                "The Defender control event directly references the other evidence item's target path.",
                "The Defender target path exactly matches a nearby USN file-change record; this does not identify the process that caused the change.",
            )
            links.append(
                _link(
                    left,
                    right,
                    relationship,
                    "strong",
                    explanation,
                )
            )
    left_path = _path_value(left)
    if _is_defender_control(right) and not _is_defender_control(left) and left_path:
        process_path, target_path = _defender_paths(right)
        if process_path and process_path == left_path:
            relationship, explanation = _defender_change_link(
                "defender_process_path",
                right,
                left,
                "The Defender control event directly references the other evidence item's process path.",
                "The file-change path matches the process path named in the Defender event; this is correlation, not proof that the process caused the change.",
            )
            links.append(
                _link(
                    right,
                    left,
                    relationship,
                    "strong",
                    explanation,
                )
            )
        if target_path and target_path == left_path:
            relationship, explanation = _defender_change_link(
                "defender_target_path",
                right,
                left,
                "The Defender control event directly references the other evidence item's target path.",
                "The Defender target path exactly matches a nearby USN file-change record; this does not identify the process that caused the change.",
            )
            links.append(
                _link(
                    right,
                    left,
                    relationship,
                    "strong",
                    explanation,
                )
            )
    return links


def _defender_paths(item: EvidenceItem) -> tuple[str, str]:
    process_path = normalize_path(_metadata_value(item, "normalized_process_path") or _metadata_value(item, "process_path"))
    target_path = normalize_path(_metadata_value(item, "normalized_target_path") or _metadata_value(item, "target"))
    if not _looks_like_windows_path(process_path):
        process_path = ""
    if not _looks_like_windows_path(target_path):
        target_path = ""
    return process_path, target_path


def _is_defender_control(item: EvidenceItem) -> bool:
    return bool(item.metadata.get("protection_control_event"))


def _download_origin_links(left: EvidenceItem, right: EvidenceItem) -> list[EvidenceLink]:
    if _is_download_origin(left) and not _is_download_origin(right):
        return _origin_links_to_other(left, right)
    if _is_download_origin(right) and not _is_download_origin(left):
        return _origin_links_to_other(right, left)
    return []


def _origin_links_to_other(origin: EvidenceItem, other: EvidenceItem) -> list[EvidenceLink]:
    links: list[EvidenceLink] = []
    origin_path = _path_value(origin)
    other_path = _path_value(other)
    if origin_path and other_path and origin_path == other_path:
        if other.type.casefold() == "filechange":
            links.append(
                _link(
                    origin,
                    other,
                    "download_origin_file_change_path",
                    "strong",
                    "The download-origin record and USN change reference the same path. This connects provenance and file-system evidence, but does not identify the downloader or cause of the change.",
                )
            )
        else:
            links.append(
                _link(
                    origin,
                    other,
                    "download_origin_path",
                    "strong",
                    "The download-origin record directly describes the same normalized path as the other evidence item.",
                )
            )
    ancestor_values = origin.metadata.get("normalized_archive_ancestors", [])
    if isinstance(ancestor_values, list) and other_path:
        ancestors = {normalize_path(str(value)) for value in ancestor_values if str(value).strip()}
        if other_path in ancestors:
            links.append(
                _link(
                    origin,
                    other,
                    "archive_origin_parent",
                    "contextual",
                    "This archive member inherited origin context from the matching parent archive. The link does not prove extraction or execution.",
                )
            )
    return links


def _is_download_origin(item: EvidenceItem) -> bool:
    return item.type.casefold() == "downloadorigin" or bool(item.metadata.get("download_origin_chain"))


def _defender_change_link(
    default_relationship: str,
    defender_item: EvidenceItem,
    other_item: EvidenceItem,
    default_explanation: str,
    nearby_explanation: str,
) -> tuple[str, str]:
    if other_item.type.casefold() != "filechange":
        return default_relationship, default_explanation
    seconds = _observed_distance_seconds(defender_item.observed_at, other_item.observed_at)
    if seconds is None or seconds > 15 * 60:
        return default_relationship, default_explanation
    minutes = max(0, round(seconds / 60))
    return f"{default_relationship}_file_change", f"{nearby_explanation} Observed within about {minutes} minute(s)."


def _observed_distance_seconds(left: str, right: str) -> float | None:
    def parse(value: str) -> datetime | None:
        normalized = str(value or "").strip().replace("Z", "+00:00")
        if not normalized:
            return None
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    left_time = parse(left)
    right_time = parse(right)
    if left_time is None or right_time is None:
        return None
    return abs((left_time - right_time).total_seconds())


def _looks_like_windows_path(value: str) -> bool:
    normalized = value.strip().replace("/", "\\")
    return bool(re.match(r"^(?:[a-z]:\\|\\\\)", normalized, re.IGNORECASE))


def _looks_like_path(value: str) -> bool:
    return ":\\" in value or value.startswith("\\\\") or "\\" in value or "/" in value
