"""Bounded header recognition for scoring context, not file safety validation.

Layouts: W3C PNG IHDR/JFIF 1.02 and PKWARE APPNOTE local file header.
No decompression or image rendering is performed here.
"""
from __future__ import annotations

import struct
import zlib


def recognize_format(sample: bytes) -> str | None:
    if sample.startswith(b"MZ"):
        return "pe_candidate"
    if _png_header(sample):
        return "png"
    if _jfif_header(sample):
        return "jpeg_jfif"
    if _zip_header(sample):
        return "zip"
    if roblox_binary_layout(sample) is not None:
        return "roblox_binary"
    return None


def roblox_binary_layout(data: bytes) -> dict[str, int] | None:
    """Recognize complete version-0 chunk framing, without decoding chunk bodies.

    Based on rbx-dom's implementation documentation. Lengths are checked against
    existing input only; declared expanded sizes never cause allocations.
    """
    if len(data) < 32 or data[:16] != b"<roblox!\x89\xff\r\n\x1a\n\x00\x00" or data[24:32] != b"\x00" * 8:
        return None
    classes, instances = struct.unpack_from("<ii", data, 16)
    if not 0 <= classes <= instances:
        return None
    position = 32
    compressed_chunks = inst_chunks = parent_chunks = 0
    for index in range(1024):
        if position + 16 > len(data):
            return None
        kind, compressed, expanded, reserved = struct.unpack_from("<4sIII", data, position)
        if reserved or kind not in {b"META", b"SSTR", b"INST", b"PROP", b"PRNT", b"END\x00"}:
            return None
        start = position + 16
        end = start + (compressed or expanded)
        if end > len(data) or (compressed and not expanded):
            return None
        if kind == b"END\x00":
            if compressed or expanded != 9 or data[start:end] != b"</roblox>" or end != len(data):
                return None
            if inst_chunks != classes or parent_chunks != 1:
                return None
            return {"chunks": index + 1, "compressed_chunks": compressed_chunks,
                    "declared_classes": classes, "declared_instances": instances}
        compressed_chunks += bool(compressed)
        inst_chunks += kind == b"INST"
        parent_chunks += kind == b"PRNT"
        position = end
    return None


def _png_header(data: bytes) -> bool:
    if len(data) < 33 or data[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":
        return False
    width, height, depth, color, compression, filtering, interlace = struct.unpack_from(">IIBBBBB", data, 16)
    depths = {0: {1, 2, 4, 8, 16}, 2: {8, 16}, 3: {1, 2, 4, 8}, 4: {8, 16}, 6: {8, 16}}
    return (
        0 < width < 2**31 and 0 < height < 2**31 and depth in depths.get(color, set())
        and compression == 0 and filtering == 0 and interlace in {0, 1}
        and zlib.crc32(data[12:29]) == int.from_bytes(data[29:33], "big")
    )


def _jfif_header(data: bytes) -> bool:
    if len(data) < 20 or data[:4] != b"\xff\xd8\xff\xe0" or data[6:11] != b"JFIF\x00":
        return False
    length = int.from_bytes(data[4:6], "big")
    return (
        data[11] == 1 and data[12] <= 2 and data[13] in {0, 1, 2}
        and int.from_bytes(data[14:16], "big") > 0 and int.from_bytes(data[16:18], "big") > 0
        and length == 16 + 3 * data[18] * data[19] and len(data) >= 4 + length
    )


def _zip_header(data: bytes) -> bool:
    if len(data) >= 22 and data[:4] == b"PK\x05\x06":
        # Empty ZIP; a populated archive must start with a local header for this recognizer.
        return data[4:20] == b"\x00" * 16 and len(data) >= 22 + int.from_bytes(data[20:22], "little")
    if len(data) < 30 or data[:4] != b"PK\x03\x04":
        return False
    version, flags, method = struct.unpack_from("<HHH", data, 4)
    name_length, extra_length = struct.unpack_from("<HH", data, 26)
    return (
        10 <= version <= 63 and method in {0, 8, 12, 14, 20, 93}
        and not flags & 0xE000 and name_length > 0
        and 30 + name_length + extra_length <= len(data)
        and b"\x00" not in data[30:30 + name_length]
    )


_EXPECTED = {
    ".rbxm": {"roblox_binary"}, ".rbxl": {"roblox_binary"},
    ".png": {"png"}, ".jpg": {"jpeg_jfif"}, ".jpeg": {"jpeg_jfif"}, ".jpe": {"jpeg_jfif"},
    ".zip": {"zip"}, ".jar": {"zip"}, ".docx": {"zip"}, ".docm": {"zip"},
    ".xlsx": {"zip"}, ".xlsm": {"zip"}, ".pptx": {"zip"}, ".pptm": {"zip"},
    ".exe": {"pe_candidate"}, ".dll": {"pe_candidate"}, ".sys": {"pe_candidate"},
    ".scr": {"pe_candidate"}, ".cpl": {"pe_candidate"},
}


def format_mismatch(content_format: str | None, suffix: str) -> bool:
    if content_format is None:
        return False
    if content_format == "pe_candidate" and suffix in {".txt", ".md", ".pdf", ".doc", ".rtf"}:
        return True
    return suffix in _EXPECTED and content_format not in _EXPECTED[suffix]
