from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .download_origin import zone_identifier_cache_token
from .models import ScanFinding
from .paths import cache_path
from .safe_io import safe_write_text
from .locking import file_lock
from .utils import normalize_key, sha256_file


SCAN_CACHE_VERSION = 12


class ScanCache:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or cache_path()
        self.records: dict[str, dict[str, Any]] = {}
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.records = {}
            return
        if not isinstance(data, dict) or data.get("version") != SCAN_CACHE_VERSION:
            self.records = {}
            return
        self.records = {key: value for key, value in data.get("records", {}).items() if isinstance(value, dict)} if isinstance(data.get("records"), dict) else {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
            current = ScanCache(self.path).records
            current.update(self.records)
            safe_write_text(self.path, json.dumps({"version": SCAN_CACHE_VERSION, "records": current}, indent=2))

    def get(self, path: Path, *, policy_fingerprint: str | None = None, cancel_event=None) -> ScanFinding | None:
        try:
            stat = path.stat()
        except OSError:
            return None
        record = self.records.get(normalize_key(path))
        if not record:
            return None
        if record.get("policy_fingerprint") != policy_fingerprint:
            return None
        if record.get("size") != stat.st_size or record.get("mtime_ns") != stat.st_mtime_ns:
            return None
        if record.get("zone_identifier") != zone_identifier_cache_token(path):
            return None
        try:
            if not record.get("sha256") or sha256_file(path, cancel_event=cancel_event) != record["sha256"]:
                return None
        except OSError:
            return None
        try:
            finding = ScanFinding.from_dict(record["finding"])
        except (KeyError, TypeError, ValueError):
            return None
        finding.cached = True
        return finding

    def put(self, path: Path, finding: ScanFinding, *, policy_fingerprint: str | None = None) -> None:
        try:
            stat = path.stat()
        except OSError:
            return
        payload = finding.to_dict()
        payload["cached"] = False
        self.records[normalize_key(path)] = {
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "sha256": finding.sha256,
            "zone_identifier": zone_identifier_cache_token(path),
            "finding": payload,
            "policy_fingerprint": policy_fingerprint,
        }
