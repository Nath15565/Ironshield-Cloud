from __future__ import annotations

from dataclasses import dataclass

from .models import DetectionReason


@dataclass(frozen=True)
class ReasonMetadata:
    code: str
    category: str
    strength: str
    false_positive_prone: bool = False
    dampenable: bool = False
    why_matters: str = ""

    @property
    def strong(self) -> bool:
        return self.strength in {"strong", "critical"}


_CATALOG: dict[str, ReasonMetadata] = {
    "script_analysis_limit": ReasonMetadata(
        "script_analysis_limit", "inspection_coverage", "context",
        why_matters="Bounded script inspection could not cover all text. This is an inspection gap with zero risk points, not evidence that the file is malicious.",
    ),
    "pe_capability_imports": ReasonMetadata(
        "pe_capability_imports", "pe_context", "context", false_positive_prone=True, dampenable=True,
        why_matters="Networking, registry/service, and debugger-related imports describe capabilities used by ordinary software as well as malware. They contribute limited context, not a standalone malware warning.",
    ),
    "file_type_mismatch": ReasonMetadata(
        "file_type_mismatch", "name_context", "strong",
        why_matters="Recognized file header bytes do not match the advertised file type. This can disguise executable or archive content. It remains reviewable even when compression would be normal for the actual format.",
    ),
    "known_signature_match": ReasonMetadata(
        "known_signature_match",
        "offline_signature",
        "critical",
        why_matters="The file matched a known local signature. This is one of IronShield's strongest static signals because it is based on an exact bundled indicator rather than a general heuristic.",
    ),
    "powershell_encoded_payload": ReasonMetadata(
        "powershell_encoded_payload",
        "script_execution",
        "strong",
        why_matters="Encoded PowerShell can hide the command a user or analyst would otherwise review. It is common in both legitimate administration and malicious launch chains, so IronShield decodes and scores the behavior it can see.",
    ),
    "living_off_land_chain": ReasonMetadata(
        "living_off_land_chain",
        "script_execution",
        "strong",
        why_matters="Living-off-the-land chains use trusted Windows tools to download, decode, or execute content. Attackers use this to blend into normal administration, so the combined chain matters more than any single command.",
    ),
    "embedded_script": ReasonMetadata(
        "embedded_script",
        "script_execution",
        "strong",
        why_matters="Executable-looking content that embeds script commands may be staging another action. This does not prove malware, but it raises confidence when paired with download, execution, or obfuscation signals.",
    ),
    "shortcut_command_chain": ReasonMetadata(
        "shortcut_command_chain",
        "shortcut_execution",
        "strong",
        why_matters="Shortcuts can launch commands while looking like ordinary files. Command or network launch strings inside a shortcut are worth reviewing because they are a common delivery technique.",
    ),
    "shortcut_remote_target": ReasonMetadata(
        "shortcut_remote_target",
        "shortcut_execution",
        "medium",
        why_matters="A shortcut that points to a remote path may cause Windows to retrieve or launch content from another system. This can be legitimate in managed environments, but it adds launch-path risk.",
    ),
    "office_autoexec_macro": ReasonMetadata(
        "office_autoexec_macro",
        "office_macro",
        "strong",
        why_matters="Auto-run macro markers can execute when a document is opened. This matters because the user may not intentionally run code even though the document can trigger it.",
    ),
    "office_macro_container": ReasonMetadata(
        "office_macro_container",
        "office_macro",
        "medium",
        why_matters="Office macro containers can hold VBA code. Many business documents use macros legitimately, but macro-capable files deserve review because they can automate execution.",
    ),
    "office_hyperlink": ReasonMetadata(
        "office_hyperlink", "office_context", "context", false_positive_prone=True,
        why_matters="A normal web or mail hyperlink is document context, not evidence of automatic external content loading. Its destination is not verified or contacted by IronShield.",
    ),
    "office_external_relationship": ReasonMetadata(
        "office_external_relationship",
        "office_macro",
        "medium",
        why_matters="External Office content relationships, unknown relationship types, and unusual hyperlink targets deserve review. Ordinary HTTP, HTTPS, and mail hyperlinks are reported separately with zero points. These rules do not verify destinations or prove execution.",
    ),
    "archive_path_traversal": ReasonMetadata(
        "archive_path_traversal",
        "archive_safety",
        "strong",
        why_matters="Archive entries with traversal paths can escape the intended extraction folder. IronShield never extracts them, but the path itself is a strong safety warning.",
    ),
    "invalid_signature": ReasonMetadata(
        "invalid_signature",
        "signature",
        "strong",
        why_matters="A broken or invalid Authenticode signature means Windows could not validate the publisher chain. That can happen after tampering, corruption, or unusual packaging, so it increases review priority.",
    ),
    "pe_suspicious_imports": ReasonMetadata(
        "pe_suspicious_imports",
        "pe_behavior",
        "strong",
        why_matters="The executable imports APIs that form high-signal behavior clusters such as injection, downloading, persistence, or credential access. Imports are static hints, not proof of runtime behavior.",
    ),
    "dll_user_writable_path": ReasonMetadata(
        "dll_user_writable_path",
        "path_context",
        "medium",
        why_matters="DLLs in user-writable or staging paths are often involved in sideloading or persistence. Some legitimate apps do this, but it makes the file's location more important.",
    ),
    "masqueraded_extension": ReasonMetadata(
        "masqueraded_extension",
        "name_context",
        "medium",
        why_matters="A filename that looks like a document or media file before ending in an executable extension can trick users into opening code. The name alone is not malicious, but it is deceptive context.",
    ),
    "script_file": ReasonMetadata(
        "script_file",
        "extension_context",
        "context",
        false_positive_prone=True,
        why_matters="Script files are designed to run commands. Many are legitimate admin tools, so this indicator mainly tells the user the file can directly perform actions if executed.",
    ),
    "suspicious_extension": ReasonMetadata(
        "suspicious_extension",
        "extension_context",
        "context",
        false_positive_prone=True,
        why_matters="This extension is commonly used for scripts, launchers, or executable content. The extension alone is not a verdict, but it affects how cautiously the file should be handled.",
    ),
    "unsigned_file": ReasonMetadata(
        "unsigned_file",
        "signature",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="Unsigned executables are common, especially for internal tools, but they lack publisher identity that Windows can validate. IronShield treats this as context rather than proof of harm.",
    ),
    "internet_downloaded": ReasonMetadata(
        "internet_downloaded",
        "origin_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="Windows marked this file as downloaded from the internet. That does not make it malicious, but origin context matters when deciding whether to trust and run a file.",
    ),
    "origin_metadata_present": ReasonMetadata(
        "origin_metadata_present",
        "origin_context",
        "informational",
        false_positive_prone=True,
        dampenable=True,
        why_matters="Windows stored origin metadata for this file. The zone, source host, referrer, archive ancestry, and surrounding timeline can help explain how it arrived, but do not establish maliciousness.",
    ),
    "suspicious_path": ReasonMetadata(
        "suspicious_path",
        "path_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="Malware and droppers often stage files in user-writable temporary, download, or profile paths. Legitimate apps also use these locations, so this is supporting context.",
    ),
    "high_entropy": ReasonMetadata(
        "high_entropy",
        "entropy_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="High entropy means the bytes look compressed, encrypted, or packed. Installers and archives often look this way, but some malware uses packing to hide content.",
    ),
    "pe_section_high_entropy": ReasonMetadata(
        "pe_section_high_entropy",
        "entropy_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="A PE section has byte patterns consistent with packed, compressed, or encrypted content. This is common in installers and protectors, but it can also hide executable payloads.",
    ),
    "pe_overlay_data": ReasonMetadata(
        "pe_overlay_data",
        "pe_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="The executable contains data after the mapped PE sections. Overlays are commonly used for installers, self-extracting archives, and some malware. This indicator alone is not malicious but contributes to the overall risk score.",
    ),
    "pe_packer_signature": ReasonMetadata(
        "pe_packer_signature",
        "pe_context",
        "context",
        false_positive_prone=True,
        dampenable=True,
        why_matters="Packer or obfuscator markers suggest the file may have been compressed, protected, or transformed. This is normal for some software, but it can make static review harder.",
    ),
    "pe_header_anomaly": ReasonMetadata(
        "pe_header_anomaly",
        "pe_structure",
        "medium",
        why_matters="Malformed PE headers can indicate corruption, unusual packing, or hand-crafted executable structure. Some edge-case software is unusual, but malformed structure increases uncertainty.",
    ),
    "pe_section_anomaly": ReasonMetadata(
        "pe_section_anomaly",
        "pe_structure",
        "medium",
        why_matters="Unusual PE section layout can make execution behavior harder to reason about. Writable executable sections, overlaps, or odd entry points are common review signals.",
    ),
    "archive_contents": ReasonMetadata(
        "archive_contents",
        "archive_safety",
        "medium",
        why_matters="The archive contains one or more entries with their own risk signals. IronShield scores the container so users know risky content is present before extracting or sharing it.",
    ),
    "archive_encrypted_entry": ReasonMetadata(
        "archive_encrypted_entry",
        "archive_safety",
        "context",
        false_positive_prone=True,
        why_matters="Encrypted archive entries cannot be inspected without a password. This is normal for some transfers, but it limits what IronShield can verify.",
    ),
    "archive_depth_limit": ReasonMetadata(
        "archive_depth_limit",
        "archive_safety",
        "context",
        false_positive_prone=True,
        why_matters="Nested archives reached IronShield's configured safety depth. The limit prevents runaway inspection while making the incomplete coverage visible.",
    ),
    "archive_unreadable": ReasonMetadata(
        "archive_unreadable",
        "archive_safety",
        "context",
        false_positive_prone=True,
        why_matters="IronShield could not read part of the archive safely. This may be corruption, an unsupported feature, or intentional structure, so the gap is shown to the user.",
    ),
    "archive_unsupported": ReasonMetadata(
        "archive_unsupported",
        "archive_safety",
        "context",
        false_positive_prone=True,
        why_matters="The archive format or compression method is not supported by IronShield's safe reader. The file is not automatically suspicious, but inspection coverage is limited.",
    ),
}

_CATEGORY_EXPLANATIONS: dict[str, str] = {
    "archive_safety": "This archive-related signal affects how safely IronShield can inspect or trust the container. It is evidence for review, not automatic proof of malicious behavior.",
    "entropy_context": "Entropy-based signals show that content may be packed, compressed, or encrypted. That can be normal, but it can also reduce visibility into what the file contains.",
    "extension_context": "The file type can run or launch code. This is context that helps users handle the file carefully before opening it.",
    "office_macro": "Office automation can be legitimate, but macro-capable documents can also execute commands. This signal helps explain the document's execution potential.",
    "path_context": "Where a file lives can change its risk. User-writable and staging locations are common in both legitimate installs and unwanted persistence.",
    "pe_behavior": "Static PE behavior hints come from executable imports or structure. They do not prove runtime behavior, but they explain why the file deserves closer review.",
    "pe_context": "PE layout context can reveal packing, appended content, or unusual executable structure. These indicators are supporting evidence rather than standalone verdicts.",
    "pe_structure": "Unexpected PE structure can make an executable harder to inspect and can be associated with packing, corruption, or unusual build tooling.",
    "script_execution": "Script and command-chain signals matter because they can perform actions directly if run. IronShield keeps them inert and explains the observed pattern.",
    "shortcut_execution": "Shortcut files can launch programs or remote content while looking harmless. These signals explain hidden launch behavior.",
    "signature": "Signature information is identity and integrity context. It helps review trust, but signed is not automatically safe and unsigned is not automatically malicious.",
    "uncatalogued": "This rule contributed to the score because IronShield found a heuristic signal. Review it together with the other evidence before making a decision.",
}


def metadata_for(code: str) -> ReasonMetadata:
    if code in _CATALOG:
        return _CATALOG[code]
    if code.startswith("archive_") and code.endswith("_limit"):
        return ReasonMetadata(code, "archive_safety", "context", false_positive_prone=True)
    return ReasonMetadata(code, "uncatalogued", "medium")


def why_this_matters(reason: DetectionReason) -> str:
    metadata = metadata_for(reason.code)
    if metadata.why_matters:
        return metadata.why_matters
    return _CATEGORY_EXPLANATIONS.get(metadata.category, _CATEGORY_EXPLANATIONS["uncatalogued"])


def has_strong_reason(reasons: list[DetectionReason]) -> bool:
    return any(metadata_for(reason.code).strong for reason in reasons)


def strong_reason_codes(reasons: list[DetectionReason]) -> list[str]:
    return sorted({reason.code for reason in reasons if metadata_for(reason.code).strong})


def all_reasons_dampenable(reasons: list[DetectionReason]) -> bool:
    return all(reason.score <= 0 or metadata_for(reason.code).dampenable for reason in reasons)
