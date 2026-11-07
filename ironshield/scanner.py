from __future__ import annotations

import io
import hashlib
import json
import os
import re
import tarfile
import time
import zipfile
import copy
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .cache import ScanCache
from .download_origin import DownloadOriginProvider, attach_inherited_origin
from .file_formats import recognize_format, format_mismatch
from .models import DetectionReason, ScanFinding, ScanSummary, risk_level, utc_now_iso
from .pe import analyze_pe
from .scoring import ScoreContext, apply_scoring_policy, build_file_profile, calculate_raw_score
from .signature import SignatureChecker
from .static_rules import analyze_static_rules, inspect_office_container
from .utils import read_prefix, sha256_bytes, sha256_file, shannon_entropy
from .file_safety import locked_file, identity, regular_path
from .policy import PilotPolicy
from .tar_budget import bounded_tar_stream, TarBudgetExceeded
from .parser_process import inspect as inspect_content, ParserLimit

PARSER_REVISION = 4


class ScanCancelled(Exception):
    """Raised internally when a user requests scan cancellation."""


@dataclass(frozen=True)
class ScanProgress:
    phase: str
    current: int
    total: int | None
    path: str | None = None
    message: str = ""


ProgressCallback = Callable[[ScanProgress], None]


@dataclass
class ArchiveLimits:
    max_extracted_size: int = 50 * 1024 * 1024
    max_file_count: int = 300
    max_recursion_depth: int = 2
    timeout_seconds: float = 12.0
    max_entry_scan_size: int = 5 * 1024 * 1024
    max_input_size: int = 64 * 1024 * 1024


@dataclass
class ScannerConfig:
    use_signature_check: bool = True
    entropy_sample_bytes: int = 1024 * 1024
    high_entropy_threshold: float = 7.2
    enable_pe_analysis: bool = True
    max_static_analysis_bytes: int = 5 * 1024 * 1024
    pe_section_entropy_threshold: float = 7.2
    pe_min_entropy_section_size: int = 1024
    pe_overlay_min_size: int = 1024 * 1024
    pe_overlay_ratio_threshold: float = 0.35
    cache_enabled: bool = True
    archive_limits: ArchiveLimits = field(default_factory=ArchiveLimits)
    suspicious_extensions: set[str] = field(
        default_factory=lambda: {
            ".scr",
            ".pif",
            ".hta",
            ".vbs",
            ".vbe",
            ".jse",
            ".wsf",
            ".wsh",
            ".ps1",
            ".psm1",
            ".cmd",
            ".bat",
            ".com",
            ".cpl",
            ".jar",
            ".lnk",
            ".reg",
        }
    )
    script_extensions: set[str] = field(
        default_factory=lambda: {
            ".ps1",
            ".psm1",
            ".vbs",
            ".vbe",
            ".js",
            ".jse",
            ".wsf",
            ".wsh",
            ".hta",
            ".bat",
            ".cmd",
        }
    )
    executable_extensions: set[str] = field(
        default_factory=lambda: {".exe", ".dll", ".sys", ".msi", ".scr", ".cpl", ".com"}
    )
    archive_extensions: set[str] = field(
        default_factory=lambda: {".zip", ".jar", ".war", ".ear", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar"}
    )
    masquerade_prefix_extensions: set[str] = field(
        default_factory=lambda: {
            ".7z",
            ".csv",
            ".doc",
            ".docx",
            ".gif",
            ".htm",
            ".html",
            ".jpg",
            ".jpeg",
            ".mp3",
            ".mp4",
            ".pdf",
            ".png",
            ".ppt",
            ".pptx",
            ".rar",
            ".rtf",
            ".txt",
            ".xls",
            ".xlsx",
            ".zip",
        }
    )
    suspicious_path_markers: tuple[str, ...] = (
        "\\appdata\\roaming\\",
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\programdata\\",
        "\\startup\\",
        "\\$recycle.bin\\",
    )
    known_clean_hashes: set[str] = field(default_factory=set)


class MalwareRiskScanner:
    def __init__(
        self,
        config: ScannerConfig | None = None,
        cache: ScanCache | None = None,
        signature_checker: SignatureChecker | None = None,
        download_origin_provider: DownloadOriginProvider | None = None,
        policy: PilotPolicy | None = None,
        max_workers: int = 4,
    ) -> None:
        self.config = config or ScannerConfig()
        self.max_workers = max(1, min(8, int(max_workers)))
        self.policy = policy or PilotPolicy()
        if policy:
            self.config.archive_limits.timeout_seconds = min(self.config.archive_limits.timeout_seconds, policy.max_archive_seconds)
        self.config.known_clean_hashes = {value.casefold() for value in self.config.known_clean_hashes}
        self.cache = cache or ScanCache()
        self.signature_checker = signature_checker or SignatureChecker()
        self.download_origin_provider = download_origin_provider or DownloadOriginProvider()
        self.scanned_count = 0
        self.cached_count = 0

    def scan_paths(
        self,
        paths: list[Path],
        recursive: bool = True,
        cancel_event: Any | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> ScanSummary:
        self.scanned_count = 0
        self.cached_count = 0
        cancel_event = _Deadline(cancel_event, self.policy.max_scan_seconds)
        started = time.monotonic()
        started_at = utc_now_iso()
        findings: list[ScanFinding] = []
        targets: list[Path] = []
        cancelled = False
        cancel_reason = None
        try:
            targets, immediate_findings = self._collect_scan_targets(paths, recursive, cancel_event, progress_callback)
            findings.extend(immediate_findings)
            self._emit_progress(
                progress_callback,
                ScanProgress("scanning", 0, len(targets), message=f"Scanning {len(targets)} file(s)"),
            )
            for index, (target, finding) in enumerate(self._inspect_targets(targets, cancel_event), start=1):
                findings.append(finding)
                self._emit_progress(
                    progress_callback,
                    ScanProgress(
                        "scanning",
                        index,
                        len(targets),
                        path=str(target),
                        message=f"Scanned {index} of {len(targets)} file(s)",
                    ),
                )
        except ScanCancelled as exc:
            cancelled = True
            cancel_reason = str(exc) or "Scan cancelled by user."
        finished_at = utc_now_iso()
        return ScanSummary(
            roots=[str(path) for path in paths],
            findings=findings,
            scanned_count=self.scanned_count,
            cached_count=self.cached_count,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=round(time.monotonic() - started, 3),
            total_count=len(targets),
            cancelled=cancelled,
            cancel_reason=cancel_reason,
        )

    def _inspect_targets(self, targets, cancel_event):
        """Bound submitted work; only this coordinator mutates aggregate state/cache."""
        workers = self.max_workers if len(targets) >= 8 else 1
        local = threading.local()
        stop = threading.Event()
        class Cancellation:
            @property
            def expired(self):
                return cancel_event.expired
            def is_set(self):
                return stop.is_set() or cancel_event.is_set()
        cancellation = Cancellation()
        initial_records = self.cache.records.copy()
        def inspect(target):
            if not hasattr(local, "scanner"):
                child = copy.copy(self)
                child.config = copy.deepcopy(self.config)
                child.scanned_count = child.cached_count = 0
                child.cache = object.__new__(ScanCache)
                child.cache.path = self.cache.path
                child.cache.records = initial_records.copy()
                child._defer_cache_save = True
                # Built-in signature memo belongs to the worker. Custom injected
                # providers retain their contract; no shared scanner counters.
                child.signature_checker = copy.copy(self.signature_checker)
                if hasattr(child.signature_checker, "_memo"):
                    child.signature_checker._memo = dict(child.signature_checker._memo)
                local.scanner = child
            child = local.scanner
            finding = child.scan_file(target, cancel_event=cancellation)
            key = str(target.resolve()).casefold()
            return finding, key, child.cache.records.get(key)

        dirty = 0
        last_save = time.monotonic()
        pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="IronShieldScan")
        pending = deque()
        remaining = iter(targets)
        try:
            for _ in range(workers):
                target = next(remaining, None)
                if target is not None:
                    pending.append((target, pool.submit(inspect, target)))
            while pending:
                self._raise_if_cancelled(cancel_event)
                target, future = pending.popleft()
                finding, key, record = future.result()
                self.cached_count += int(finding.cached)
                self.scanned_count += int(not finding.cached)
                if self.config.cache_enabled and not finding.cached:
                    if record is None:
                        self.cache.records.pop(key, None)
                    else:
                        self.cache.records[key] = record
                        dirty += 1
                if dirty >= 50 or (dirty and time.monotonic() - last_save >= 2):
                    self.cache.save()
                    dirty = 0
                    last_save = time.monotonic()
                yield target, finding
                self._raise_if_cancelled(cancel_event)
                target = next(remaining, None)
                if target is not None:
                    pending.append((target, pool.submit(inspect, target)))
        finally:
            stop.set()
            pool.shutdown(wait=True, cancel_futures=True)
            if dirty:
                self.cache.save()

    def scan_file(self, path: Path, use_cache: bool = True, cancel_event: Any | None = None) -> ScanFinding:
        path = Path(path)
        cancel_event = _Deadline(cancel_event, self.policy.max_scan_seconds)
        counts_before = self.scanned_count, self.cached_count
        self._raise_if_cancelled(cancel_event)
        try:
            if not self.policy.permits_scan_path(path):
                raise ValueError("Managed policy does not permit this target.")
            with locked_file(path):
                before = identity(path)
                fingerprint = self._policy_fingerprint()
                finding = self._scan_stable_file(path, use_cache, cancel_event)
                if before != identity(path):
                    raise OSError("File identity changed during inspection; results cannot be reused.")
                if self.config.cache_enabled and not finding.cached and not finding.error and fingerprint == self._policy_fingerprint():
                    self.cache.put(path, finding, policy_fingerprint=fingerprint)
                    if not getattr(self, "_defer_cache_save", False):
                        self.cache.save()
                return finding
        except (OSError, ValueError) as exc:
            self.scanned_count, self.cached_count = counts_before[0] + 1, counts_before[1]
            self.cache.records.pop(str(path.resolve()).casefold(), None)
            return self._path_error_finding(path, str(exc))

    def _scan_stable_file(self, path, use_cache, cancel_event):
        policy_fingerprint = self._policy_fingerprint()
        if use_cache and self.config.cache_enabled and not self.config.known_clean_hashes:
            cached = self.cache.get(path, policy_fingerprint=policy_fingerprint, cancel_event=cancel_event)
            if cached:
                self.cached_count += 1
                return cached
        finding = self._scan_real_file(path, cancel_event)
        self.scanned_count += 1
        return finding

    def _policy_fingerprint(self) -> str:
        # Recompute per file: ScannerConfig and its nested limits are mutable.
        payload = json.dumps({"parser_revision": PARSER_REVISION, "config": asdict(self.config)}, sort_keys=True, separators=(",", ":"),
                             default=lambda value: sorted(value) if isinstance(value, set) else value)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def scan_bytes(
        self,
        data: bytes,
        name: str,
        display_path: str,
        depth: int = 0,
        archive_started: float | None = None,
        cancel_event: Any | None = None,
    ) -> ScanFinding:
        self._raise_if_cancelled(cancel_event)
        if not getattr(self, "_inside_parser", False):
            remaining = self.config.archive_limits.timeout_seconds - (time.monotonic() - archive_started) if archive_started else self.config.archive_limits.timeout_seconds
            try:
                return inspect_content("bytes", self.config, (data, name, display_path, depth, remaining), cancel_event, remaining)
            except ParserLimit:
                profile = {"inspection_recorded": True, "inspection_limits": ["Content parser resource limit or unavailable worker."]}
                return ScanFinding(path=display_path, display_path=display_path, sha256=sha256_bytes(data),
                    size=len(data), file_type=self._file_type(self._suffix_for_name(name)),
                    risk_score=0, risk_level="Unknown", reasons=[], file_profile=profile, source="archive")
        suffix = self._suffix_for_name(name)
        reasons = self._extension_reasons(suffix)
        reasons.extend(self._name_reasons(name))
        if data:
            entropy = shannon_entropy(data[: self.config.entropy_sample_bytes])
            if entropy >= self.config.high_entropy_threshold:
                reasons.append(
                    DetectionReason(
                        "high_entropy",
                        "High entropy",
                        f"Byte distribution entropy is {entropy:.2f}; packed or encrypted content can look like this.",
                        20,
                    )
                )
            reasons.extend(self._static_content_reasons(data[: self.config.max_static_analysis_bytes], name, suffix, len(data), cancel_event))
        children: list[ScanFinding] = []
        if self._is_archive_name(name) or recognize_format(data) == "zip":
            if depth >= self.config.archive_limits.max_recursion_depth:
                reasons.append(
                    DetectionReason(
                        "archive_depth_limit",
                        "Archive recursion limit reached",
                        f"Nested archive depth {depth} reached the configured limit.",
                        0,
                    )
                )
            else:
                archive_reasons, children = self._scan_archive_bytes(
                    data,
                    display_path=display_path,
                    depth=depth + 1,
                    started=archive_started or time.monotonic(),
                    cancel_event=cancel_event,
                )
                reasons.extend(self._new_office_reasons(reasons, archive_reasons))
        profile = build_file_profile(name, suffix, data, len(data), reasons)
        self._record_inspection(profile, len(data), suffix)
        score_result = apply_scoring_policy(reasons, children, ScoreContext(file_profile=profile))
        score = score_result.final_score
        return ScanFinding(
            path=display_path,
            display_path=display_path,
            sha256=sha256_bytes(data),
            size=len(data),
            file_type=self._file_type(suffix),
            risk_score=score,
            risk_level=risk_level(score),
            reasons=reasons,
            children=children,
            source="archive",
            raw_score=score_result.raw_score,
            score_adjustments=score_result.adjustments,
            file_profile=profile,
        )

    def _scan_real_file(self, path: Path, cancel_event: Any | None = None) -> ScanFinding:
        self._raise_if_cancelled(cancel_event)
        display_path = str(path)
        try:
            stat = path.stat()
        except OSError as exc:
            return ScanFinding(
                path=display_path,
                display_path=display_path,
                sha256=None,
                size=0,
                file_type="unreadable",
                risk_score=0,
                risk_level="Unknown",
                reasons=[],
                error=str(exc),
            )
        suffix = path.suffix.lower()
        signature_status: str | None = None
        signer: str | None = None
        reasons = self._extension_reasons(suffix)
        reasons.extend(self._name_reasons(path.name))
        origin_result = self.download_origin_provider.analyze_path(path)
        download_origin = origin_result.chain
        if self._has_suspicious_path(path):
            reasons.append(
                DetectionReason(
                    "suspicious_path",
                    "Suspicious path",
                    "File is located in a path commonly abused for persistence or staging.",
                    15,
                )
            )
        if download_origin is not None and download_origin.indicates_external_origin:
            reasons.append(
                DetectionReason(
                    "internet_downloaded",
                    "Internet-zone origin metadata",
                    (
                        f"Windows Zone.Identifier metadata labels the file as {download_origin.zone_name} origin"
                        + (f" from {download_origin.origin_host}." if download_origin.origin_host else ".")
                        + " This describes the copy's recorded transfer zone, not its creator or original creation location. Origin is context, not a malware verdict."
                    ),
                    20,
                )
            )
        elif download_origin is not None:
            reasons.append(
                DetectionReason(
                    "origin_metadata_present",
                    "Download-origin metadata present",
                    f"Windows Zone.Identifier metadata labels the file as {download_origin.zone_name}; review with other evidence.",
                    0,
                )
            )
        sha256: str | None
        try:
            sha256 = sha256_file(path, cancel_event=cancel_event)
            self._raise_if_cancelled(cancel_event)
            sample = read_prefix(path, max(self.config.entropy_sample_bytes, self.config.max_static_analysis_bytes))
            entropy = shannon_entropy(sample[: self.config.entropy_sample_bytes])
        except OSError as exc:
            return ScanFinding(
                path=display_path,
                display_path=display_path,
                sha256=None,
                size=stat.st_size,
                file_type="unreadable",
                risk_score=0,
                risk_level="Unknown",
                reasons=[],
                error=str(exc),
            )
        if entropy >= self.config.high_entropy_threshold:
            reasons.append(
                DetectionReason(
                    "high_entropy",
                    "High entropy",
                    f"Byte distribution entropy is {entropy:.2f}; packed or encrypted files can look like this.",
                        20,
                    )
                )
        reasons.extend(self._static_content_reasons(sample[: self.config.max_static_analysis_bytes], path.name, suffix, stat.st_size, cancel_event))
        if suffix == ".dll" and self._has_suspicious_path(path):
            reasons.append(
                DetectionReason(
                    "dll_user_writable_path",
                    "DLL in user-writable path",
                    "DLL is located in a user-writable or staging path commonly abused for sideloading.",
                    22,
                )
            )
        if self.config.use_signature_check and suffix in self.config.executable_extensions:
            signature = self.signature_checker.check(path)
            signature_status = signature.status
            signer = signature.signer
            if signature.status == "NotSigned":
                reasons.append(
                    DetectionReason(
                        "unsigned_file",
                        "Unsigned file",
                        "Executable file has no Authenticode signature. This is context, not a verdict.",
                        15,
                    )
                )
            elif signature.signed is False:
                reasons.append(
                    DetectionReason(
                        "invalid_signature",
                        "Invalid signature",
                        f"Authenticode status is {signature.status}.",
                        30,
                    )
                )
        children: list[ScanFinding] = []
        if self._is_archive_name(path.name) or recognize_format(sample) == "zip":
            archive_reasons, children = self._scan_archive_path(path, cancel_event)
            reasons.extend(self._new_office_reasons(reasons, archive_reasons))
            if download_origin is not None:
                attach_inherited_origin(children, download_origin)
        profile = build_file_profile(path.name, suffix, sample, stat.st_size, reasons)
        self._record_inspection(profile, stat.st_size, suffix)
        if self.config.use_signature_check and suffix in self.config.executable_extensions and signature_status not in {
            "Valid", "NotSigned", "HashMismatch", "NotTrusted", "NotSupportedFileFormat", "Incompatible",
        }:
            profile["inspection_limits"].append(f"Authenticode could not be verified: {signature_status or 'unavailable'}.")
        context = ScoreContext(
            signature_status=signature_status,
            signer=signer,
            file_profile=profile,
            known_clean=bool(sha256 and sha256.casefold() in self.config.known_clean_hashes),
        )
        score_result = apply_scoring_policy(reasons, children, context)
        score = score_result.final_score
        return ScanFinding(
            path=display_path,
            display_path=display_path,
            sha256=sha256,
            size=stat.st_size,
            file_type=self._file_type(suffix),
            risk_score=score,
            risk_level=risk_level(score),
            reasons=reasons,
            children=children,
            raw_score=score_result.raw_score,
            score_adjustments=score_result.adjustments,
            signature_status=signature_status,
            signer=signer,
            file_profile=profile,
            download_origin=download_origin,
        )

    def _static_content_reasons(
        self,
        data: bytes,
        name: str,
        suffix: str,
        original_size: int,
        cancel_event: Any | None = None,
    ) -> list[DetectionReason]:
        if not getattr(self, "_inside_parser", False):
            try:
                return inspect_content("static", self.config, (data, name, suffix, original_size), cancel_event)
            except ParserLimit:
                return [DetectionReason("parser_resource_limit", "Content inspection limited",
                    "Content parser resource limit or unavailable worker.", 0)]
        reasons: list[DetectionReason] = []
        content_format = recognize_format(data)
        if format_mismatch(content_format, suffix):
            reasons.append(DetectionReason(
                "file_type_mismatch", "File contents do not match extension",
                f"Header bytes indicate {content_format}, which does not match the advertised {suffix} file type.", 30,
            ))
        static_result = analyze_static_rules(data, name)
        reasons.extend(static_result.reasons)
        if self.config.enable_pe_analysis and (suffix in self.config.executable_extensions or data.startswith(b"MZ")):
            pe = analyze_pe(
                data,
                original_size=original_size,
                section_entropy_threshold=self.config.pe_section_entropy_threshold,
                min_entropy_section_size=self.config.pe_min_entropy_section_size,
                cancel_event=cancel_event,
            )
            for limit in pe.inspection_limits:
                reasons.append(DetectionReason("pe_analysis_limit", "PE inspection limited", limit, 0))
            if pe.header_anomalies:
                reasons.append(
                    DetectionReason(
                        "pe_header_anomaly",
                        "PE header anomaly",
                        _join_evidence(pe.header_anomalies),
                        20,
                    )
                )
            if pe.section_anomalies:
                reasons.append(
                    DetectionReason(
                        "pe_section_anomaly",
                        "PE section anomaly",
                        _join_evidence(pe.section_anomalies),
                        18,
                    )
                )
            if pe.high_entropy_sections:
                reasons.append(
                    DetectionReason(
                        "pe_section_high_entropy",
                        "High-entropy PE section",
                        "PE section entropy is high for: " + ", ".join(pe.high_entropy_sections[:5]) + ".",
                        18,
                    )
                )
            if self._has_large_pe_overlay(pe.overlay_size, original_size):
                ratio = pe.overlay_size / max(original_size, 1)
                reasons.append(
                    DetectionReason(
                        "pe_overlay_data",
                        "Large PE overlay",
                        f"PE has {pe.overlay_size} bytes of overlay data after mapped sections ({ratio:.0%} of file size).",
                        16,
                    )
                )
            packer_markers = list(pe.packer_markers)
            if pe.is_pe and static_result.packer_markers and (pe.high_entropy_sections or pe.section_anomalies or pe.packer_markers):
                packer_markers.extend(f"bytes:{marker}" for marker in static_result.packer_markers)
            if packer_markers:
                reasons.append(
                    DetectionReason(
                        "pe_packer_signature",
                        "Packer or obfuscator marker",
                        "PE contains packer-like markers: " + ", ".join(sorted(set(packer_markers))[:8]) + ".",
                        30,
                    )
                )
            strong_imports = [group for group in pe.suspicious_import_groups if group in {"process injection", "credential access APIs"}]
            capability_imports = [group for group in pe.suspicious_import_groups if group not in strong_imports]
            if capability_imports:
                reasons.append(DetectionReason(
                    "pe_capability_imports", "General PE capabilities",
                    "PE imports include " + ", ".join(capability_imports)
                    + ". These APIs are also routine in legitimate applications; imports alone do not establish malicious behavior.",
                    8,
                ))
            if strong_imports:
                reasons.append(
                    DetectionReason(
                        "pe_suspicious_imports",
                        "Suspicious PE import cluster",
                        "PE imports match higher-risk clusters: " + ", ".join(strong_imports) + ". Static imports do not prove execution.",
                        26,
                    )
                )
        return self._dedupe_reasons(reasons)

    def _extension_reasons(self, suffix: str) -> list[DetectionReason]:
        reasons: list[DetectionReason] = []
        if suffix in self.config.suspicious_extensions:
            reasons.append(
                DetectionReason(
                    "suspicious_extension",
                    "Suspicious extension",
                    f"Extension {suffix or '(none)'} is commonly used for executable scripts or launchers.",
                    18,
                )
            )
        if suffix in self.config.script_extensions:
            reasons.append(
                DetectionReason(
                    "script_file",
                    "Script file",
                    f"Extension {suffix} can run commands when opened by a script host.",
                    16,
                )
            )
        return reasons

    def _name_reasons(self, name: str) -> list[DetectionReason]:
        suffixes = [suffix.casefold() for suffix in Path(name).suffixes]
        if len(suffixes) < 2:
            return []
        final_suffix = suffixes[-1]
        prefix_suffixes = suffixes[:-1]
        launch_suffixes = self.config.executable_extensions | self.config.script_extensions | {".lnk"}
        if final_suffix not in launch_suffixes:
            return []
        visible_suffix = next((suffix for suffix in reversed(prefix_suffixes) if suffix in self.config.masquerade_prefix_extensions), None)
        if not visible_suffix:
            return []
        return [
            DetectionReason(
                "masqueraded_extension",
                "Masqueraded executable extension",
                f"Filename presents as {visible_suffix} before executable suffix {final_suffix}.",
                24,
            )
        ]

    def _scan_archive_path(
        self,
        path: Path,
        cancel_event: Any | None = None,
    ) -> tuple[list[DetectionReason], list[ScanFinding]]:
        started = time.monotonic()
        limit = self.config.archive_limits.max_input_size
        if limit < 0:
            raise ValueError("Archive max_input_size must be nonnegative.")
        try:
            if path.stat().st_size > limit:
                return [self._archive_input_limit_reason()], []
            data = bytearray()
            with path.open("rb") as handle:
                while len(data) <= limit:
                    self._raise_if_cancelled(cancel_event)
                    if self._archive_timed_out(started):
                        return [self._archive_limit_reason("timeout", "Archive read timeout", "Archive input read exceeded the configured timeout.")], []
                    chunk = handle.read(min(1024 * 1024, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
            # Also catches files that grow after the stat check, with only one extra byte read.
            if len(data) > limit:
                return [self._archive_input_limit_reason()], []
        except OSError as exc:
            return (
                [
                    DetectionReason(
                        "archive_unreadable",
                        "Archive could not be inspected",
                        str(exc),
                        0,
                    )
                ],
                [],
            )
        self._raise_if_cancelled(cancel_event)
        return self._scan_archive_bytes(data, display_path=str(path), depth=0, started=started, cancel_event=cancel_event)

    def _archive_input_limit_reason(self) -> DetectionReason:
        return DetectionReason("archive_input_size_limit", "Archive input-size limit",
                               f"Archive input exceeds {self.config.archive_limits.max_input_size} bytes; contents were not inspected.", 0)

    def _scan_archive_bytes(
        self,
        data: bytes,
        display_path: str,
        depth: int,
        started: float,
        cancel_event: Any | None = None,
    ) -> tuple[list[DetectionReason], list[ScanFinding]]:
        self._raise_if_cancelled(cancel_event)
        if len(data) > self.config.archive_limits.max_input_size:
            return [self._archive_input_limit_reason()], []
        if not getattr(self, "_inside_parser", False):
            remaining = self.config.archive_limits.timeout_seconds - (time.monotonic() - started)
            try:
                return inspect_content("archive", self.config, (data, display_path, depth, remaining), cancel_event, remaining)
            except ParserLimit:
                return [DetectionReason("parser_resource_limit", "Archive inspection limited",
                    "Archive parser resource limit or unavailable worker.", 0)], []
        if self._archive_timed_out(started):
            return [self._archive_limit_reason("timeout", "Archive scan timeout", "Archive inspection exceeded the configured timeout.")], []
        if depth > self.config.archive_limits.max_recursion_depth:
            return (
                [
                    DetectionReason(
                        "archive_depth_limit",
                        "Archive recursion limit reached",
                        f"Nested archive depth {depth} exceeded the configured limit.",
                        0,
                    )
                ],
                [],
            )
        stream = io.BytesIO(data)
        try:
            if zipfile.is_zipfile(stream):
                stream.seek(0)
                return self._scan_zip(stream, display_path, depth, started, cancel_event)
            stream.seek(0)
            try:
                return self._scan_tar(stream, display_path, depth, started, cancel_event)
            except tarfile.TarError:
                pass
        except TarBudgetExceeded as exc:
            return [self._archive_limit_reason("metadata", "TAR inspection limited", str(exc))], []
        except (OSError, tarfile.TarError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError) as exc:
            return (
                [
                    DetectionReason(
                        "archive_unreadable",
                        "Archive could not be inspected",
                        str(exc),
                        0,
                    )
                ],
                [],
            )
        return (
            [
                DetectionReason(
                    "archive_unsupported",
                    "Archive format unsupported",
                    "File extension suggests an archive, but the format is not supported by the safe inspector.",
                    0,
                )
            ],
            [],
        )

    def _scan_zip(
        self,
        stream: io.BytesIO,
        display_path: str,
        depth: int,
        started: float,
        cancel_event: Any | None = None,
    ) -> tuple[list[DetectionReason], list[ScanFinding]]:
        reasons: list[DetectionReason] = []
        children: list[ScanFinding] = []
        total_size = 0
        count = 0
        limits = self.config.archive_limits
        with zipfile.ZipFile(stream) as archive:
            for info in archive.infolist():
                self._raise_if_cancelled(cancel_event)
                if info.is_dir():
                    continue
                if self._archive_timed_out(started):
                    reasons.append(self._archive_limit_reason("timeout", "Archive scan timeout", "Archive inspection exceeded the configured timeout."))
                    break
                count += 1
                if count > limits.max_file_count:
                    reasons.append(
                        self._archive_limit_reason(
                            "file_count",
                            "Archive file count limit",
                            f"Archive contains more than {limits.max_file_count} files.",
                        )
                    )
                    break
                total_size += info.file_size
                if total_size > limits.max_extracted_size:
                    reasons.append(
                        self._archive_limit_reason(
                            "extracted_size",
                            "Archive extracted-size limit",
                            f"Archive expands beyond {limits.max_extracted_size} bytes.",
                        )
                    )
                    break
                if self._archive_entry_has_unsafe_path(info.filename):
                    reasons.append(
                        DetectionReason(
                            "archive_path_traversal",
                            "Archive path traversal name",
                            f"{info.filename} could write outside an extraction folder if handled unsafely.",
                            25,
                        )
                    )
                    continue
                if info.flag_bits & 0x1:
                    reasons.append(
                        DetectionReason(
                            "archive_encrypted_entry",
                            "Encrypted archive entry",
                            f"{info.filename} is encrypted and cannot be inspected safely.",
                            0,
                        )
                    )
                    continue
                if info.file_size > limits.max_entry_scan_size:
                    reasons.append(
                        self._archive_limit_reason(
                            "entry_size",
                            "Archive entry scan-size limit",
                            f"{info.filename} is larger than {limits.max_entry_scan_size} bytes.",
                        )
                    )
                    continue
                try:
                    with archive.open(info, "r") as handle:
                        entry_data = handle.read(limits.max_entry_scan_size + 1)
                except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
                    reasons.append(DetectionReason("archive_unreadable", "Archive entry could not be inspected",
                                                   f"{info.filename}: {exc}", 0))
                    continue
                child = self.scan_bytes(
                    entry_data,
                    name=info.filename,
                    display_path=f"{display_path}!/{info.filename}",
                    depth=depth,
                    archive_started=started,
                    cancel_event=cancel_event,
                )
                if child.is_suspicious or child.inspection_status != "completed":
                    children.append(child)
            if not any(reason.code in {"archive_timeout_limit", "archive_file_count_limit", "archive_extracted_size_limit"}
                       for reason in reasons):
                if self._archive_timed_out(started):
                    reasons.append(self._archive_limit_reason("timeout", "Archive scan timeout", "Archive inspection exceeded the configured timeout."))
                else:
                    reasons.extend(inspect_office_container(archive))
        self._add_archive_contents_reason(reasons, children)
        return reasons, children

    def _scan_tar(
        self,
        stream: io.BytesIO,
        display_path: str,
        depth: int,
        started: float,
        cancel_event: Any | None = None,
    ) -> tuple[list[DetectionReason], list[ScanFinding]]:
        reasons: list[DetectionReason] = []
        children: list[ScanFinding] = []
        total_size = 0
        count = 0
        limits = self.config.archive_limits
        expanded = bounded_tar_stream(stream.getvalue(), limits.max_extracted_size,
                                      started + limits.timeout_seconds, cancel_event)
        with tarfile.open(fileobj=expanded, mode="r:") as archive:
            # Iterate lazily so member limits apply before reading every TAR header.
            for member in archive:
                self._raise_if_cancelled(cancel_event)
                if self._archive_timed_out(started):
                    reasons.append(self._archive_limit_reason("timeout", "Archive scan timeout", "Archive inspection exceeded the configured timeout."))
                    break
                count += 1
                if count > limits.max_file_count:
                    reasons.append(
                        self._archive_limit_reason(
                            "file_count",
                            "Archive file count limit",
                            f"Archive contains more than {limits.max_file_count} files.",
                        )
                    )
                    break
                if not member.isfile():
                    continue
                total_size += member.size
                if total_size > limits.max_extracted_size:
                    reasons.append(
                        self._archive_limit_reason(
                            "extracted_size",
                            "Archive extracted-size limit",
                            f"Archive expands beyond {limits.max_extracted_size} bytes.",
                        )
                    )
                    break
                if self._archive_entry_has_unsafe_path(member.name):
                    reasons.append(
                        DetectionReason(
                            "archive_path_traversal",
                            "Archive path traversal name",
                            f"{member.name} could write outside an extraction folder if handled unsafely.",
                            25,
                        )
                    )
                    continue
                if member.size > limits.max_entry_scan_size:
                    reasons.append(
                        self._archive_limit_reason(
                            "entry_size",
                            "Archive entry scan-size limit",
                            f"{member.name} is larger than {limits.max_entry_scan_size} bytes.",
                        )
                    )
                    continue
                extracted = archive.extractfile(member)
                if extracted is None:
                    continue
                entry_data = extracted.read(limits.max_entry_scan_size + 1)
                child = self.scan_bytes(
                    entry_data,
                    name=member.name,
                    display_path=f"{display_path}!/{member.name}",
                    depth=depth,
                    archive_started=started,
                    cancel_event=cancel_event,
                )
                if child.is_suspicious or child.inspection_status != "completed":
                    children.append(child)
        self._add_archive_contents_reason(reasons, children)
        return reasons, children

    def _archive_timed_out(self, started: float) -> bool:
        return time.monotonic() - started > self.config.archive_limits.timeout_seconds

    @staticmethod
    def _archive_limit_reason(code: str, label: str, detail: str) -> DetectionReason:
        return DetectionReason(f"archive_{code}_limit", label, detail, 0)

    @staticmethod
    def _add_archive_contents_reason(reasons: list[DetectionReason], children: list[ScanFinding]) -> None:
        children = [child for child in children if child.is_suspicious]
        if not children:
            return
        names = ", ".join(child.display_path.split("!/", 1)[-1] for child in children[:5])
        more = "" if len(children) <= 5 else f" and {len(children) - 5} more"
        reasons.append(
            DetectionReason(
                "archive_contents",
                "Archive contents",
                f"Archive contains suspicious entries: {names}{more}.",
                min(35, 15 + len(children) * 5),
            )
        )

    def _score_with_children(self, reasons: list[DetectionReason], children: list[ScanFinding]) -> int:
        return calculate_raw_score(reasons, children)

    def _record_inspection(self, profile: dict[str, Any], size: int, suffix: str) -> None:
        limits: list[str] = []
        inspected = min(size, self.config.max_static_analysis_bytes)
        if inspected < size:
            limits.append(f"Static content rules inspected the first {inspected} of {size} bytes; hashing does not inspect the remaining content.")
        if not self.config.enable_pe_analysis and suffix in self.config.executable_extensions:
            limits.append("PE analysis was disabled.")
        if suffix in {".rbxm", ".rbxl"} or profile.get("content_format") == "roblox_binary":
            limits.append("Roblox model properties and embedded script sources were not decoded or semantically inspected; format recognition does not establish model safety.")
        profile.update(inspection_recorded=True, static_analysis_bytes=inspected, inspection_limits=limits)

    def _has_large_pe_overlay(self, overlay_size: int, original_size: int) -> bool:
        if overlay_size < self.config.pe_overlay_min_size:
            return False
        return overlay_size / max(original_size, 1) >= self.config.pe_overlay_ratio_threshold

    @staticmethod
    def _new_office_reasons(existing: list[DetectionReason], archive: list[DetectionReason]) -> list[DetectionReason]:
        office_codes = {"office_external_relationship", "office_hyperlink", "office_macro_container"}
        seen = {reason.code for reason in existing if reason.code in office_codes}
        result = []
        for reason in archive:
            if reason.code in seen:
                continue
            result.append(reason)
            if reason.code in office_codes:
                seen.add(reason.code)
        return result

    @staticmethod
    def _dedupe_reasons(reasons: list[DetectionReason]) -> list[DetectionReason]:
        deduped: dict[str, DetectionReason] = {}
        for reason in reasons:
            existing = deduped.get(reason.code)
            if existing is None or reason.score > existing.score:
                deduped[reason.code] = reason
        return list(deduped.values())

    def _has_suspicious_path(self, path: Path) -> bool:
        normalized = str(path).casefold().replace("/", "\\")
        return any(marker in normalized for marker in self.config.suspicious_path_markers)

    def _is_archive_name(self, name: str) -> bool:
        lowered = name.casefold()
        if lowered.endswith((".tar.gz", ".tar.bz2", ".tar.xz")):
            return True
        return self._suffix_for_name(lowered) in self.config.archive_extensions

    @staticmethod
    def _archive_entry_has_unsafe_path(name: str) -> bool:
        normalized = name.replace("\\", "/")
        parts = [part for part in normalized.split("/") if part not in {"", "."}]
        return normalized.startswith("/") or bool(re.match(r"^[a-zA-Z]:", normalized)) or ".." in parts

    @staticmethod
    def _suffix_for_name(name: str) -> str:
        lowered = name.casefold()
        for suffix in (".tar.gz", ".tar.bz2", ".tar.xz"):
            if lowered.endswith(suffix):
                return suffix
        return Path(lowered).suffix

    def _file_type(self, suffix: str) -> str:
        if suffix in self.config.archive_extensions or suffix in {".tar.gz", ".tar.bz2", ".tar.xz"}:
            return "archive"
        if suffix in self.config.script_extensions:
            return "script"
        if suffix in self.config.executable_extensions:
            return "executable"
        return "file"

    def _collect_scan_targets(
        self,
        paths: list[Path],
        recursive: bool,
        cancel_event: Any | None,
        progress_callback: ProgressCallback | None,
    ) -> tuple[list[Path], list[ScanFinding]]:
        targets: list[Path] = []
        immediate_findings: list[ScanFinding] = []
        def allowed(candidate, directory=False):
            self._raise_if_cancelled(cancel_event)
            try:
                regular_path(candidate, directory=directory)
                if not self.policy.permits_scan_path(candidate):
                    raise ValueError("Managed policy does not permit this target.")
                return True
            except (OSError, ValueError) as exc:
                immediate_findings.append(self._path_error_finding(candidate, str(exc)))
                return False

        for raw_path in paths:
            self._raise_if_cancelled(cancel_event)
            path = Path(raw_path)
            self._emit_progress(progress_callback, ScanProgress("discovering", len(targets), None,
                path=str(path), message=f"Discovering files in {path}"))
            if not allowed(path, directory=path.is_dir()):
                continue
            if path.is_file():
                targets.append(path)
                continue
            def walk_error(exc):
                immediate_findings.append(self._path_error_finding(Path(exc.filename or path), str(exc)))
            for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
                self._raise_if_cancelled(cancel_event)
                dirs[:] = [name for name in dirs if recursive and allowed(Path(root) / name, directory=True)]
                for name in files:
                    candidate = Path(root) / name
                    if allowed(candidate):
                        targets.append(candidate)
                        if len(targets) % 100 == 0:
                            self._emit_progress(progress_callback, ScanProgress("discovering", len(targets), None,
                                path=str(candidate), message=f"Discovered {len(targets)} file(s)"))
        # Overlapping selected roots must not inspect the same path twice.
        # Distinct hard-link paths retain their own path-dependent context.
        unique = {}
        for target in targets:
            unique.setdefault(str(target.absolute()).casefold(), target)
        return list(unique.values()), immediate_findings

    @staticmethod
    def _path_error_finding(path: Path, error: str) -> ScanFinding:
        return ScanFinding(
            path=str(path),
            display_path=str(path),
            sha256=None,
            size=0,
            file_type="unreadable",
            risk_score=0,
            risk_level="Unknown",
            reasons=[],
            error=error,
        )

    @staticmethod
    def _raise_if_cancelled(cancel_event: Any | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Scan time limit reached." if getattr(cancel_event, "expired", False) else "Scan cancelled by user.")

    @staticmethod
    def _emit_progress(progress_callback: ProgressCallback | None, progress: ScanProgress) -> None:
        if progress_callback:
            progress_callback(progress)


def _join_evidence(items: list[str], limit: int = 5) -> str:
    shown = items[:limit]
    detail = " ".join(item.rstrip(".") + "." for item in shown)
    if len(items) > limit:
        detail += f" {len(items) - limit} more signal(s) omitted."
    return detail


class _Deadline:
    def __init__(self, event, seconds):
        self.event = event
        self.end = time.monotonic() + seconds

    @property
    def expired(self):
        return time.monotonic() >= self.end or bool(getattr(self.event, "expired", False))

    def is_set(self):
        return self.expired or bool(self.event and self.event.is_set())
