from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import DetectionReason, ScanFinding, ScoreAdjustment
from .rules_catalog import all_reasons_dampenable, has_strong_reason
from .file_formats import recognize_format, format_mismatch, roblox_binary_layout


KNOWN_CLEAN_CAP = 10
SIGNED_INSTALLER_CAP = 24

INSTALLER_SUFFIXES = {".exe"}
INSTALLER_NAME_MARKERS = (
    "install",
    "installer",
    "setup",
    "websetup",
    "bootstrap",
    "updater",
    "update",
    "package",
    "redistributable",
    "redist",
    "runtime",
)
PACKED_CONTEXT_CODES = {
    "high_entropy",
    "pe_section_high_entropy",
    "pe_overlay_data",
    "pe_packer_signature",
}


@dataclass(frozen=True)
class ScoreContext:
    signature_status: str | None = None
    signer: str | None = None
    file_profile: dict[str, Any] = field(default_factory=dict)
    known_clean: bool = False


@dataclass(frozen=True)
class ScoreResult:
    raw_score: int
    final_score: int
    adjustments: list[ScoreAdjustment] = field(default_factory=list)


def calculate_raw_score(reasons: list[DetectionReason], children: list[ScanFinding] | None = None) -> int:
    score = sum(max(0, reason.score) for reason in reasons)
    children = [child for child in (children or []) if child.is_suspicious]
    if children:
        score += min(35, max(child.risk_score for child in children) // 2)
    return min(100, score)


def apply_scoring_policy(
    reasons: list[DetectionReason],
    children: list[ScanFinding] | None = None,
    context: ScoreContext | None = None,
) -> ScoreResult:
    context = context or ScoreContext()
    raw_score = calculate_raw_score(reasons, children)
    final_score = raw_score
    adjustments: list[ScoreAdjustment] = []
    independent = list(reasons)

    # These labels describe the same extension, not independent evidence.
    extension_reasons = [reason for reason in reasons if reason.code in {"suspicious_extension", "script_file"}]
    if len(extension_reasons) > 1:
        independent = [reason for reason in reasons if reason not in extension_reasons]
        independent.append(max(extension_reasons, key=lambda reason: reason.score))
        final_score = calculate_raw_score(independent, children)
        if final_score != raw_score:
            adjustments.append(ScoreAdjustment(
                code="extension_overlap", label="Overlapping extension indicators",
                detail="Script type and suspicious extension describe the same fact; only the strongest contributes points.",
                delta=final_score - raw_score,
            ))

    if raw_score <= 0 or _has_strong_evidence(reasons, children):
        return ScoreResult(raw_score=raw_score, final_score=final_score, adjustments=adjustments)

    # Keep the raw entropy observation, but avoid treating expected container/image
    # compression as independent malware evidence. Strong evidence bypasses this.
    if context.file_profile.get("expected_compression"):
        independent = [reason for reason in independent if reason.code != "high_entropy"]
        adjusted = calculate_raw_score(independent, children)
        if adjusted < final_score:
            adjustments.append(ScoreAdjustment(
                code="expected_compression", label="Expected format compression",
                detail=f"Recognized {context.file_profile.get('content_format')} format context removes generic entropy points; other evidence and inspection limits remain.",
                delta=adjusted - final_score,
            ))
            final_score = adjusted

    if context.known_clean and final_score > KNOWN_CLEAN_CAP:
        adjusted = KNOWN_CLEAN_CAP
        adjustments.append(
            ScoreAdjustment(
                code="known_clean_corpus_cap",
                label="Known-clean corpus cap",
                detail="Exact known-clean corpus hash capped context-only score.",
                delta=adjusted - final_score,
            )
        )
        final_score = adjusted

    if _is_verified_signed_installer_context(reasons, context) and final_score > SIGNED_INSTALLER_CAP:
        adjusted = SIGNED_INSTALLER_CAP
        adjustments.append(
            ScoreAdjustment(
                code="signed_installer_context_cap",
                label="Verified installer context cap",
                detail="Verified installer context reduced compression and ordinary capability indicators; stronger evidence prevents this cap.",
                delta=adjusted - final_score,
            )
        )
        final_score = adjusted

    return ScoreResult(raw_score=raw_score, final_score=final_score, adjustments=adjustments)


def build_file_profile(
    name: str,
    suffix: str,
    sample: bytes,
    size: int,
    reasons: list[DetectionReason],
) -> dict[str, Any]:
    codes = {reason.code for reason in reasons}
    content_format = recognize_format(sample)
    roblox_layout = roblox_binary_layout(sample) if content_format == "roblox_binary" else None
    lowered = Path(name).name.casefold()
    name_markers = [marker for marker in INSTALLER_NAME_MARKERS if marker in lowered]
    valid_pe_parse = sample.startswith(b"MZ") and "pe_header_anomaly" not in codes
    packed_or_compressed = bool(codes & PACKED_CONTEXT_CODES)
    installer_like = suffix in INSTALLER_SUFFIXES and valid_pe_parse and (suffix == ".msi" or bool(name_markers))
    return {
        "valid_pe_parse": valid_pe_parse,
        "installer_like": installer_like,
        "installer_markers": name_markers,
        "packed_or_compressed": packed_or_compressed,
        "size": size,
        "content_format": content_format,
        "format_recognition": "bounded_chunk_layout" if roblox_layout else "bounded_header" if content_format else "unknown",
        "roblox_layout": roblox_layout,
        "expected_compression": (
            (content_format in {"zip", "png", "jpeg_jfif"}
             or bool(roblox_layout and roblox_layout["compressed_chunks"] and len(sample) == size))
            and not format_mismatch(content_format, suffix)
            and not codes.intersection({"archive_unsupported", "archive_unreadable"})
        ),
    }


def _is_verified_signed_installer_context(reasons: list[DetectionReason], context: ScoreContext) -> bool:
    if context.signature_status != "Valid":
        return False
    profile = context.file_profile or {}
    if not profile.get("valid_pe_parse") or not profile.get("installer_like"):
        return False
    return all_reasons_dampenable(reasons)


def _has_strong_evidence(reasons: list[DetectionReason], children: list[ScanFinding] | None) -> bool:
    if has_strong_reason(reasons):
        return True
    for child in children or []:
        if _has_strong_evidence(child.reasons, child.children):
            return True
    return False
