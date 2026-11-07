from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ironshield import __version__


def validate(bundle: Path, require_signature: bool = False) -> list[str]:
    errors: list[str] = []
    required = ("IronShield.exe", "IronShieldCLI.exe", "README.md", "Uninstall-IronShield.ps1",
                "release-manifest.json", "IronShield.sbom.cdx.json", "build-info.json")
    for name in required:
        if not (bundle / name).is_file():
            errors.append(f"Missing required release file: {name}")
    if errors:
        return errors
    try:
        manifest = json.loads((bundle / "release-manifest.json").read_text(encoding="utf-8"))
        build_info = json.loads((bundle / "build-info.json").read_text(encoding="utf-8"))
        sbom = json.loads((bundle / "IronShield.sbom.cdx.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"Release metadata is unreadable: {exc}"]
    if manifest.get("schema") != "ironshield.release-manifest.v1":
        errors.append("Release manifest schema is invalid.")
    if manifest.get("version") != __version__ or build_info.get("version") != __version__:
        errors.append(f"Release metadata version must match {__version__}.")
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        errors.append("SBOM must be CycloneDX 1.5.")
    manifest_paths = {str(item.get("path", "")) for item in manifest.get("files", [])}
    actual_paths = {
        path.relative_to(bundle).as_posix()
        for path in bundle.rglob("*")
        if path.is_file() and path.name != "release-manifest.json"
    }
    for extra in sorted(actual_paths - manifest_paths):
        errors.append(f"Unlisted file exists in bundle: {extra}")
    for missing in sorted(manifest_paths - actual_paths):
        errors.append(f"Manifest file is missing: {missing}")
    for item in manifest.get("files", []):
        path = bundle / str(item.get("path", ""))
        if not path.is_file():
            continue
        if _sha256(path) != item.get("sha256"):
            errors.append(f"Manifest hash mismatch: {item.get('path')}")
    if require_signature:
        for executable in ("IronShield.exe", "IronShieldCLI.exe"):
            signature = _signature_status(bundle / executable)
            if signature != "Valid":
                errors.append(f"{executable} Authenticode signature is not valid: {signature}")
    return errors


def _signature_status(path: Path) -> str:
    if os.name != "nt":
        return "unsupported-platform"
    quoted = str(path.resolve()).replace("'", "''")
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"(Get-AuthenticodeSignature -LiteralPath '{quoted}').Status"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return result.stdout.strip() or result.stderr.strip() or "unavailable"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate IronShield packaged release integrity.")
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--require-signature", action="store_true")
    args = parser.parse_args()
    errors = validate(args.bundle, require_signature=args.require_signature)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print(f"Release artifacts valid: {args.bundle}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
