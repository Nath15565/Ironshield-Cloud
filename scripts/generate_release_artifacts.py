from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ironshield import __version__
from ironshield.models import utc_now_iso
from ironshield.safe_io import safe_write_text


def generate(bundle: Path) -> tuple[Path, Path, Path]:
    bundle = bundle.resolve()
    for executable in ("IronShield.exe", "IronShieldCLI.exe"):
        if not (bundle / executable).exists():
            raise FileNotFoundError(bundle / executable)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://ironshield.local/releases/{__version__}')}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {"type": "application", "name": "IronShield", "version": __version__},
            "tools": {"components": [{"type": "application", "name": "PyInstaller", "version": _package_version("pyinstaller")} ]},
        },
        "components": [],
    }
    sbom_path = bundle / "IronShield.sbom.cdx.json"
    safe_write_text(sbom_path, json.dumps(sbom, indent=2))
    build_info = {
        "schema": "ironshield.build-info.v1",
        "version": __version__,
        "generated_at": utc_now_iso(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "bundle_type": "pyinstaller-onedir",
    }
    build_info_path = bundle / "build-info.json"
    safe_write_text(build_info_path, json.dumps(build_info, indent=2))
    manifest_path = bundle / "release-manifest.json"
    files = []
    for path in sorted(bundle.rglob("*")):
        if not path.is_file() or path == manifest_path:
            continue
        files.append({
            "path": path.relative_to(bundle).as_posix(),
            "size": path.stat().st_size,
            "sha256": _sha256(path),
        })
    manifest = {
        "schema": "ironshield.release-manifest.v1",
        "version": __version__,
        "generated_at": utc_now_iso(),
        "files": files,
    }
    safe_write_text(manifest_path, json.dumps(manifest, indent=2))
    return manifest_path, sbom_path, build_info_path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate IronShield release manifest, SBOM, and build metadata.")
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    for output in generate(args.bundle):
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
