from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ironshield import __version__
from ironshield.safe_io import safe_write_text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    parts = [int(part) for part in __version__.split(".")]
    while len(parts) < 4:
        parts.append(0)
    version_tuple = tuple(parts[:4])
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={version_tuple}, prodvers={version_tuple}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
    StringStruct('CompanyName', 'IronShield'),
    StringStruct('FileDescription', 'IronShield Defensive Security Dashboard'),
    StringStruct('FileVersion', '{__version__}'),
    StringStruct('InternalName', 'IronShield'),
    StringStruct('OriginalFilename', 'IronShield.exe'),
    StringStruct('ProductName', 'IronShield'),
    StringStruct('ProductVersion', '{__version__}')
  ])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])]
)\n"""
    safe_write_text(args.output, text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
