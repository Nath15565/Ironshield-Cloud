from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .utils import shannon_entropy


IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_ORDINAL_FLAG32 = 0x80000000
IMAGE_ORDINAL_FLAG64 = 0x8000000000000000

PACKER_SECTION_NAMES = {
    "upx",
    "upx0",
    "upx1",
    "aspack",
    "mpress",
    "themida",
    "petite",
    "packed",
}
PACKER_STRINGS = (
    b"UPX!",
    b"UPX0",
    b"UPX1",
    b"ASPack",
    b"MPRESS",
    b"Themida",
)

INJECTION_APIS = {
    "openprocess",
    "virtualallocex",
    "virtualprotectex",
    "writeprocessmemory",
    "createremotethread",
    "ntcreatethreadex",
    "queueuserapc",
    "setwindowshookexw",
    "setwindowshookexa",
}
DOWNLOAD_APIS = {
    "urldownloadtofilea",
    "urldownloadtofilew",
    "internetopenurla",
    "internetopenurlw",
    "internetconnecta",
    "internetconnectw",
    "httpsendrequesta",
    "httpsendrequestw",
    "winhttpopen",
    "winhttpconnect",
    "winhttpsendrequest",
    "wsastartup",
    "connect",
}
PERSISTENCE_APIS = {
    "regcreatekeyexa",
    "regcreatekeyexw",
    "regsetvalueexa",
    "regsetvalueexw",
    "createservicea",
    "createservicew",
    "startservicea",
    "startservicew",
}
CREDENTIAL_APIS = {
    "cryptunprotectdata",
    "minidumpwritedump",
    "credreadw",
    "credreada",
    "vaultenumerateitems",
    "vaultgetitem",
}
ANTI_ANALYSIS_APIS = {
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "outputdebugstringa",
    "outputdebugstringw",
}


@dataclass(frozen=True)
class PeSection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    entropy: float | None = None

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_READ)


@dataclass
class PeAnalysis:
    is_pe: bool = False
    machine: int | None = None
    pe_type: str | None = None
    entry_point_rva: int | None = None
    image_base: int | None = None
    sections: list[PeSection] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    header_anomalies: list[str] = field(default_factory=list)
    section_anomalies: list[str] = field(default_factory=list)
    high_entropy_sections: list[str] = field(default_factory=list)
    packer_markers: list[str] = field(default_factory=list)
    suspicious_import_groups: list[str] = field(default_factory=list)
    overlay_size: int = 0
    truncated: bool = False
    inspection_limits: list[str] = field(default_factory=list)


def analyze_pe(
    data: bytes,
    original_size: int | None = None,
    section_entropy_threshold: float = 7.2,
    min_entropy_section_size: int = 1024,
    cancel_event=None,
) -> PeAnalysis:
    original_size = len(data) if original_size is None else original_size
    result = PeAnalysis(truncated=len(data) < original_size)
    if len(data) < 2 or data[:2] != b"MZ":
        return result
    if len(data) < 0x40:
        result.header_anomalies.append("DOS header is truncated.")
        return result
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None:
        result.header_anomalies.append("PE header offset is unreadable.")
        return result
    if e_lfanew < 0x40 or e_lfanew > original_size - 4:
        result.header_anomalies.append(f"PE header offset {e_lfanew} is outside the file.")
        return result
    if e_lfanew + 24 > len(data):
        result.header_anomalies.append("PE header is outside the available scan window.")
        return result
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        result.header_anomalies.append("MZ header does not point to a valid PE signature.")
        return result

    result.is_pe = True
    machine = _u16(data, e_lfanew + 4)
    section_count = _u16(data, e_lfanew + 6)
    optional_size = _u16(data, e_lfanew + 20)
    result.machine = machine
    if section_count is None or optional_size is None:
        result.header_anomalies.append("COFF header is truncated.")
        return result
    if section_count == 0 or section_count > 96:
        result.header_anomalies.append(f"Unusual PE section count: {section_count}.")
        result.inspection_limits.append("PE section count exceeds the supported inspection range (1–96).")
        return result

    optional_offset = e_lfanew + 24
    section_table_offset = optional_offset + optional_size
    if optional_size < 2 or section_table_offset > len(data):
        result.header_anomalies.append("Optional header or section table is truncated.")
        return result
    magic = _u16(data, optional_offset)
    if magic == 0x10B:
        result.pe_type = "PE32"
        data_directory_offset = optional_offset + 96
        number_of_rva_and_sizes_offset = optional_offset + 92
        image_base = _u32(data, optional_offset + 28)
    elif magic == 0x20B:
        result.pe_type = "PE32+"
        data_directory_offset = optional_offset + 112
        number_of_rva_and_sizes_offset = optional_offset + 108
        image_base = _u64(data, optional_offset + 24)
    else:
        result.header_anomalies.append(f"Unknown optional-header magic: 0x{(magic or 0):04x}.")
        data_directory_offset = 0
        number_of_rva_and_sizes_offset = 0
        image_base = None
    result.entry_point_rva = _u32(data, optional_offset + 16)
    result.image_base = image_base

    sections = _parse_sections(
        data,
        section_table_offset,
        section_count,
        original_size,
        section_entropy_threshold,
        min_entropy_section_size,
        result,
        cancel_event,
    )
    result.sections = sections
    _evaluate_section_layout(result, original_size, cancel_event)
    _parse_imports(data, magic, data_directory_offset, number_of_rva_and_sizes_offset, sections, result, cancel_event)
    _evaluate_imports(result)
    _evaluate_packers(data, result)
    if len(result.section_anomalies) > 128:
        result.section_anomalies = result.section_anomalies[:128]
        result.inspection_limits.append("PE diagnostic limit reached.")
    return result


def _parse_sections(
    data: bytes,
    table_offset: int,
    section_count: int,
    original_size: int,
    entropy_threshold: float,
    min_entropy_size: int,
    result: PeAnalysis,
    cancel_event=None,
) -> list[PeSection]:
    sections: list[PeSection] = []
    table_end = table_offset + section_count * 40
    if table_end > len(data):
        result.header_anomalies.append("Section table is truncated.")
        return sections
    entropy_budget = 16 * 1024 * 1024
    for index in range(section_count):
        _check_cancelled(cancel_event)
        offset = table_offset + index * 40
        raw_name = data[offset : offset + 8].split(b"\0", 1)[0]
        name = raw_name.decode("ascii", errors="ignore") or f"section_{index}"
        virtual_size = _u32(data, offset + 8) or 0
        virtual_address = _u32(data, offset + 12) or 0
        raw_size = _u32(data, offset + 16) or 0
        raw_pointer = _u32(data, offset + 20) or 0
        characteristics = _u32(data, offset + 36) or 0
        entropy: float | None = None
        if raw_size and raw_pointer:
            if raw_pointer + raw_size > original_size:
                result.section_anomalies.append(f"{name} raw data extends beyond file size.")
            if raw_pointer < len(data):
                available_end = min(len(data), raw_pointer + raw_size)
                section_data = data[raw_pointer:available_end]
                if len(section_data) >= min_entropy_size:
                    if len(section_data) > entropy_budget:
                        result.inspection_limits.append("PE cumulative entropy work limit reached.")
                    else:
                        entropy_budget -= len(section_data)
                        entropy = shannon_entropy(section_data)
                    if entropy is not None and entropy >= entropy_threshold:
                        result.high_entropy_sections.append(f"{name} ({entropy:.2f})")
        section = PeSection(
            name=name,
            virtual_size=virtual_size,
            virtual_address=virtual_address,
            raw_size=raw_size,
            raw_pointer=raw_pointer,
            characteristics=characteristics,
            entropy=entropy,
        )
        sections.append(section)
    return sections


def _evaluate_section_layout(result: PeAnalysis, original_size: int, cancel_event=None) -> None:
    ranges: list[tuple[int, int, str]] = []
    max_raw_end = 0
    entry_section: PeSection | None = None
    for section in result.sections:
        normalized_name = section.name.strip(".").casefold()
        if normalized_name in PACKER_SECTION_NAMES:
            result.packer_markers.append(f"section:{section.name}")
        if section.executable and section.writable:
            result.section_anomalies.append(f"{section.name} is both executable and writable.")
        if section.raw_size and section.raw_pointer:
            start = section.raw_pointer
            end = section.raw_pointer + section.raw_size
            max_raw_end = max(max_raw_end, end)
            ranges.append((start, end, section.name))
        if result.entry_point_rva is not None:
            virtual_end = section.virtual_address + max(section.virtual_size, section.raw_size)
            if section.virtual_address <= result.entry_point_rva < virtual_end:
                entry_section = section
    for index, (start, end, name) in enumerate(ranges):
        _check_cancelled(cancel_event)
        for other_start, other_end, other_name in ranges[index + 1 :]:
            if start < other_end and other_start < end:
                if len(result.section_anomalies) < 128:
                    result.section_anomalies.append(f"{name} overlaps {other_name}.")
                elif "PE diagnostic limit reached." not in result.inspection_limits:
                    result.inspection_limits.append("PE diagnostic limit reached.")
    if result.entry_point_rva is not None and result.sections:
        if entry_section is None:
            result.section_anomalies.append("Entry point is outside all sections.")
        elif not entry_section.executable:
            result.section_anomalies.append(f"Entry point is in non-executable section {entry_section.name}.")
    if max_raw_end and original_size > max_raw_end:
        result.overlay_size = original_size - max_raw_end


def _check_cancelled(cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        from .scanner import ScanCancelled
        raise ScanCancelled("PE inspection cancelled.")


def _parse_imports(
    data: bytes,
    magic: int | None,
    data_directory_offset: int,
    number_of_rva_and_sizes_offset: int,
    sections: list[PeSection],
    result: PeAnalysis,
    cancel_event=None,
) -> None:
    if magic not in {0x10B, 0x20B} or not sections:
        return
    number_of_rva_and_sizes = _u32(data, number_of_rva_and_sizes_offset)
    if number_of_rva_and_sizes is None or number_of_rva_and_sizes < 2:
        return
    import_directory_entry = data_directory_offset + 8
    import_rva = _u32(data, import_directory_entry)
    import_size = _u32(data, import_directory_entry + 4) or 0
    if not import_rva:
        return
    import_offset = _rva_to_offset(import_rva, sections)
    if import_offset is None or import_offset >= len(data):
        result.header_anomalies.append("Import directory points outside the available file data.")
        return
    thunk_size = 8 if magic == 0x20B else 4
    ordinal_flag = IMAGE_ORDINAL_FLAG64 if magic == 0x20B else IMAGE_ORDINAL_FLAG32
    max_descriptors = min(256, max(1, import_size // 20) if import_size else 256)
    for descriptor_index in range(max_descriptors):
        _check_cancelled(cancel_event)
        descriptor_offset = import_offset + descriptor_index * 20
        if descriptor_offset + 20 > len(data):
            return
        original_first_thunk = _u32(data, descriptor_offset) or 0
        name_rva = _u32(data, descriptor_offset + 12) or 0
        first_thunk = _u32(data, descriptor_offset + 16) or 0
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            return
        dll_name = _read_rva_string(data, name_rva, sections)
        if not dll_name:
            continue
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = _rva_to_offset(thunk_rva, sections)
        functions: list[str] = []
        if thunk_offset is not None:
            for thunk_index in range(512):
                if thunk_index % 32 == 0:
                    _check_cancelled(cancel_event)
                value_offset = thunk_offset + thunk_index * thunk_size
                if value_offset + thunk_size > len(data):
                    break
                thunk_value = _u64(data, value_offset) if thunk_size == 8 else _u32(data, value_offset)
                if not thunk_value:
                    break
                if thunk_value & ordinal_flag:
                    continue
                function_name = _read_rva_string(data, int(thunk_value) + 2, sections)
                if function_name:
                    functions.append(function_name)
        result.imports[dll_name] = functions


def _evaluate_imports(result: PeAnalysis) -> None:
    imported = {name.casefold() for names in result.imports.values() for name in names}
    groups: list[str] = []
    if (
        {"writeprocessmemory", "openprocess"} <= imported
        and imported & {"virtualallocex", "virtualprotectex"}
        and imported & {"createremotethread", "ntcreatethreadex", "queueuserapc", "setwindowshookexw", "setwindowshookexa"}
    ):
        groups.append("process injection")
    if len(imported & DOWNLOAD_APIS) >= 3:
        groups.append("network downloader")
    if len(imported & PERSISTENCE_APIS) >= 2:
        groups.append("persistence APIs")
    if len(imported & CREDENTIAL_APIS) >= 2:
        groups.append("credential access APIs")
    if len(imported & ANTI_ANALYSIS_APIS) >= 2:
        groups.append("anti-analysis APIs")
    result.suspicious_import_groups = groups


def _evaluate_packers(data: bytes, result: PeAnalysis) -> None:
    for marker in PACKER_STRINGS:
        if marker in data:
            result.packer_markers.append(f"bytes:{marker.decode('ascii', errors='ignore')}")
    result.packer_markers = sorted(set(result.packer_markers), key=str.casefold)


def _rva_to_offset(rva: int, sections: list[PeSection]) -> int | None:
    for section in sections:
        virtual_size = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + virtual_size:
            delta = rva - section.virtual_address
            if delta >= section.raw_size and section.raw_size:
                return None
            return section.raw_pointer + delta
    return None


def _read_rva_string(data: bytes, rva: int, sections: list[PeSection], max_length: int = 256) -> str | None:
    offset = _rva_to_offset(rva, sections)
    if offset is None or offset >= len(data):
        return None
    end = min(len(data), offset + max_length)
    raw = data[offset:end].split(b"\0", 1)[0]
    if not raw:
        return None
    return raw.decode("ascii", errors="ignore")


def _u16(data: bytes, offset: int) -> int | None:
    return _unpack("<H", data, offset)


def _u32(data: bytes, offset: int) -> int | None:
    return _unpack("<I", data, offset)


def _u64(data: bytes, offset: int) -> int | None:
    return _unpack("<Q", data, offset)


def _unpack(fmt: str, data: bytes, offset: int) -> int | None:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        return None
    return struct.unpack_from(fmt, data, offset)[0]
