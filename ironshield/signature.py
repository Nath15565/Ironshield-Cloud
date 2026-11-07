from __future__ import annotations

import json
import os
import subprocess
from .windows_launch import trusted_executable, launch_options
import base64
from dataclasses import dataclass
from pathlib import Path
from .utils import sha256_file
from .file_safety import locked_file, identity


@dataclass(frozen=True)
class SignatureInfo:
    signed: bool | None
    status: str
    signer: str | None = None
    error: str | None = None


class SignatureChecker:
    """Read-only Authenticode checker for Windows executable files."""

    def __init__(self, timeout_seconds: float = 5.0) -> None:
        self.timeout_seconds = timeout_seconds
        self._memo: dict[tuple[str, int, int, str], SignatureInfo] = {}

    def check(self, path: Path) -> SignatureInfo:
        try:
            with locked_file(path):
                before = identity(path)
                digest = sha256_file(path)
                key = (str(path.resolve()).casefold(), before[2], before[3], digest)
                if key in self._memo:
                    return self._memo[key]
                info = self._check_uncached(path)
                if before != identity(path):
                    raise OSError("File changed during signature inspection.")
                self._memo[key] = info
                return info
        except (OSError, ValueError) as exc:
            return SignatureInfo(signed=None, status="File identity unavailable", error=str(exc))

    def _check_uncached(self, path: Path) -> SignatureInfo:
        if os.name != "nt":
            return SignatureInfo(signed=None, status="Unsupported platform")
        if not path.exists():
            return SignatureInfo(signed=None, status="Missing file")
        # -Command appends trailing arguments to its script text on Windows.
        # Pass a fully formed read-only script with a quoted literal path instead.
        literal_path = str(path.resolve()).replace("'", "''")
        script = (
            "$ErrorActionPreference='Stop'; "
            f"$sig = Get-AuthenticodeSignature -LiteralPath '{literal_path}'; "
            "[pscustomobject]@{"
            "Status=[string]$sig.Status;"
            "Signer=if($sig.SignerCertificate){$sig.SignerCertificate.Subject}else{$null}"
            "} | ConvertTo-Json -Compress"
        )
        command = [
            trusted_executable("powershell"),
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            base64.b64encode(script.encode("utf-16le")).decode("ascii"),
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
                **launch_options(),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return SignatureInfo(signed=None, status="Signature check unavailable", error=str(exc))
        if completed.returncode != 0:
            return SignatureInfo(
                signed=None,
                status="Signature check failed",
                error=(completed.stderr or completed.stdout).strip(),
            )
        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            return SignatureInfo(signed=None, status="Signature check parse failed", error=str(exc))
        status = str(payload.get("Status") or "Unknown")
        signer = payload.get("Signer")
        signed = True if status == "Valid" else (
            False if status in {"NotSigned", "HashMismatch", "NotTrusted", "NotSupportedFileFormat", "Incompatible"} else None
        )
        return SignatureInfo(signed=signed, status=status, signer=signer)
