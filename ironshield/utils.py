from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
from typing import Any


def _raise_if_cancelled(cancel_event: Any | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        from .scanner import ScanCancelled

        raise ScanCancelled()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024, cancel_event: Any | None = None) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            _raise_if_cancelled(cancel_event)
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_prefix(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(max_bytes)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    frequencies = [0] * 256
    for byte in data:
        frequencies[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in frequencies:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return entropy


def has_zone_identifier(path: Path) -> bool:
    if os.name != "nt":
        return False
    ads_path = f"{path}:Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read(4096)
    except OSError:
        return False
    return "ZoneId=" in content


def normalize_key(path: Path) -> str:
    try:
        return str(path.resolve()).casefold()
    except OSError:
        return str(path.absolute()).casefold()
