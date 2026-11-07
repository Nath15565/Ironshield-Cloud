from __future__ import annotations

import os
from pathlib import Path


def _ensure_dir(path: Path) -> Path | None:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        try:
            path.chmod(0o700)
        except OSError:
            pass
    except OSError:
        return None
    return path


def app_data_dir() -> Path:
    candidates: list[Path] = []
    override = os.environ.get("IRONSHIELD_HOME")
    if override:
        candidates.append(Path(override))
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "IronShield")
    candidates.extend([Path.cwd() / ".ironshield-data", Path.home() / ".ironshield"])
    for candidate in candidates:
        root = _ensure_dir(candidate)
        if root is not None:
            return root
    raise OSError("No writable IronShield data directory is available.")


def reports_dir() -> Path:
    documents = Path.home() / "Documents"
    candidates = []
    if documents.exists():
        candidates.append(documents / "IronShield Reports")
    candidates.append(app_data_dir() / "reports")
    for candidate in candidates:
        path = _ensure_dir(candidate)
        if path is not None:
            return path
    raise OSError("No writable IronShield reports directory is available.")


def quarantine_dir() -> Path:
    path = _ensure_dir(app_data_dir() / "quarantine")
    if path is None:
        raise OSError("No writable IronShield quarantine directory is available.")
    return path


def cache_path() -> Path:
    return app_data_dir() / "scan-cache.json"
