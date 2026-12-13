"""Low-level PE parsing helpers."""

from __future__ import annotations

import logging
import struct
from pathlib import Path
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

_PE_SIGNATURE_SIZE_BYTES = 4
_COFF_HEADER_SIZE_BYTES = 20
_PE32_PLUS_MAGIC = 0x20B
_CHECKSUM_WORD_SIZE_BYTES = 4
_CHECKSUM_HIGH_BIT = 0x80000000
_SECTION_HEADER_SIZE_BYTES = 40
_PE32_OPTIONAL_HEADER_SIZE = 96
_PE32_PLUS_OPTIONAL_HEADER_SIZE = 112
_MAX_OPTIONAL_HEADER_SIZE = 4096
_DATA_DIRECTORY_ENTRY_SIZE = 8
_BASE_RELOCATION_DIRECTORY_INDEX = 5
_BASE_RELOCATION_BLOCK_HEADER_SIZE = 8
_BASE_RELOCATION_MAX_DIRECTORY_SIZE = 64 * 1024 * 1024
_BASE_RELOCATION_PAGE_SIZE = 0x1000
_BASE_RELOCATION_OFFSET_MASK = 0x0FFF
_PE_RVA_MAX = 0xFFFFFFFF


def seek_to_pe_header(f: BinaryIO) -> int | None:
    """Validate the MZ stub, follow e_lfanew, and validate the PE signature.

    Leaves the stream positioned just past the PE signature and returns the PE
    header offset, or None if the stream is not a valid PE image.
    """
    if f.read(2) != b"MZ":
        return None
    f.seek(0x3C)
    pe_offset_bytes = f.read(_PE_SIGNATURE_SIZE_BYTES)
    if len(pe_offset_bytes) != _PE_SIGNATURE_SIZE_BYTES:
        return None
    pe_offset: int = struct.unpack("<I", pe_offset_bytes)[0]
    f.seek(pe_offset)
    if f.read(_PE_SIGNATURE_SIZE_BYTES) != b"PE\x00\x00":
        return None
    return pe_offset


def read_pe_header(binary_path: Path) -> dict[str, Any] | None:
    """Read PE header information from a binary path."""
    try:
        with open(binary_path, "rb") as f:
            pe_offset = seek_to_pe_header(f)
            if pe_offset is None:
                return None

            coff_header = f.read(_COFF_HEADER_SIZE_BYTES)
            if len(coff_header) != _COFF_HEADER_SIZE_BYTES:
                return None
            coff = parse_coff_header(coff_header)

            optional_header_offset = pe_offset + 24
            f.seek(optional_header_offset)
            magic = struct.unpack("<H", f.read(2))[0]
            is_pe32_plus = magic == _PE32_PLUS_MAGIC
            header_size = coff["size_optional"]
            minimum_header_size = _PE32_PLUS_OPTIONAL_HEADER_SIZE if is_pe32_plus else _PE32_OPTIONAL_HEADER_SIZE
            if header_size < minimum_header_size or header_size > _MAX_OPTIONAL_HEADER_SIZE:
                return None

            f.seek(optional_header_offset)
            optional_header = f.read(header_size)
            optional = parse_optional_header(optional_header, is_pe32_plus)

            checksum_offset = optional_header_offset + 64

            return {
                "pe_offset": pe_offset,
                "machine": coff["machine"],
                "num_sections": coff["num_sections"],
                "timestamp": coff["timestamp"],
                "size_optional": coff["size_optional"],
                "characteristics": coff["characteristics"],
                "is_pe32_plus": is_pe32_plus,
                "image_base": optional["image_base"],
                "entry_point": optional["entry_point"],
                "section_alignment": optional["section_alignment"],
                "file_alignment": optional["file_alignment"],
                "checksum_offset": checksum_offset,
                "num_data_directories": optional["num_data_directories"],
                "size_headers": optional["size_headers"],
                "base_relocation_rva": optional["base_relocation_rva"],
                "base_relocation_size": optional["base_relocation_size"],
                "optional_header_offset": optional_header_offset,
            }
    except Exception as e:
        logger.error(f"Failed to read PE header: {e}")
        return None


def get_checksum_offset(binary_path: Path) -> int | None:
    """Get the offset of the PE checksum in the file."""
    try:
        with open(binary_path, "rb") as f:
            pe_offset = seek_to_pe_header(f)
            if pe_offset is None:
                return None

            checksum_offset = pe_offset + 24 + 64

            f.seek(0, 2)
            file_size = f.tell()
            if checksum_offset + _CHECKSUM_WORD_SIZE_BYTES > file_size:
                return None

            return int(checksum_offset)
    except Exception:
        return None


def calculate_pe_checksum(binary_path: Path) -> int:
    """Calculate PE checksum using Microsoft's algorithm."""
    with open(binary_path, "rb") as f:
        data = f.read()

    checksum_offset = get_checksum_offset(binary_path)
    if checksum_offset is None:
        return sum(data) % (2**32)

    checksum = 0
    for i in range(0, len(data), _CHECKSUM_WORD_SIZE_BYTES):
        if i == checksum_offset:
            continue

        chunk = data[i : i + _CHECKSUM_WORD_SIZE_BYTES]
        if len(chunk) < _CHECKSUM_WORD_SIZE_BYTES:
            chunk = chunk + b"\x00" * (_CHECKSUM_WORD_SIZE_BYTES - len(chunk))

        word = struct.unpack("<I", chunk)[0]
        checksum = (checksum + word) & 0xFFFFFFFF
        if checksum >= _CHECKSUM_HIGH_BIT:
            checksum = (checksum & 0x7FFFFFFF) << 1 | 1

    checksum = (checksum + len(data)) & 0xFFFFFFFF
    return checksum


def calculate_simple_checksum(binary_path: Path) -> int:
    """Simple checksum (legacy)."""
    with open(binary_path, "rb") as f:
        data = f.read()
    return sum(data) % (2**32)


def get_sections_fallback(binary_path: Path) -> list[dict[str, Any]]:
    """Parse PE sections without lief by walking the section header table."""
    try:
        sections: list[dict[str, Any]] = []
        with open(binary_path, "rb") as f:
            pe_offset = seek_to_pe_header(f)
            if pe_offset is None:
                return []
            coff_header = f.read(_COFF_HEADER_SIZE_BYTES)
            if len(coff_header) != _COFF_HEADER_SIZE_BYTES:
                return []
            _machine, num_sections, _ts, _ptr_sym, _num_sym, size_optional, _chars = struct.unpack(
                "<HHIIIHH", coff_header
            )
            f.seek(size_optional, 1)

            max_sections = 10000
            if num_sections > max_sections:
                logger.warning(f"Excessive section count {num_sections}, limiting to {max_sections}")
                num_sections = max_sections

            for _ in range(num_sections):
                section = f.read(_SECTION_HEADER_SIZE_BYTES)
                if len(section) != _SECTION_HEADER_SIZE_BYTES:
                    break
                sections.append(parse_pe_section_entry(section))
        return sections
    except Exception as e:
        logger.error(f"Failed to parse PE sections fallback: {e}")
        return []


def read_pe_base_relocation_addresses(binary_path: Path) -> tuple[set[int], int] | None:
    """Read base-relocation RVAs and image base without optional PE libraries.

    A missing relocation directory is a valid, conclusive empty result. Any
    malformed, truncated, or unmappable directory fails closed with ``None``.
    """
    header = read_pe_header(binary_path)
    if header is None:
        return None

    image_base = int(header["image_base"])
    directory_rva = int(header["base_relocation_rva"])
    directory_size = int(header["base_relocation_size"])
    if directory_rva == 0 and directory_size == 0:
        return set(), image_base
    if (
        directory_rva == 0
        or directory_size < _BASE_RELOCATION_BLOCK_HEADER_SIZE
        or directory_size > _BASE_RELOCATION_MAX_DIRECTORY_SIZE
    ):
        return None

    try:
        data = binary_path.read_bytes()
    except OSError:
        return None

    directory_offset = _pe_rva_to_file_offset(binary_path, header, directory_rva, directory_size, len(data))
    addresses = (
        None if directory_offset is None else _parse_pe_base_relocation_blocks(data, directory_offset, directory_size)
    )
    if addresses is None:
        return None
    return addresses, image_base


def _pe_rva_to_file_offset(
    binary_path: Path, header: dict[str, Any], rva: int, size: int, file_size: int
) -> int | None:
    if rva < int(header["size_headers"]):
        return rva if rva + size <= int(header["size_headers"]) and rva + size <= file_size else None
    for section in get_sections_fallback(binary_path):
        virtual_address = int(section["virtual_address"])
        delta = rva - virtual_address
        if delta < 0 or delta + size > int(section["raw_size"]):
            continue
        candidate = int(section["offset"]) + delta
        if candidate + size <= file_size:
            return candidate
    return None


def _parse_pe_base_relocation_blocks(data: bytes, offset: int, size: int) -> set[int] | None:
    end = offset + size
    cursor = offset
    addresses: set[int] = set()
    while cursor < end:
        if end - cursor < _BASE_RELOCATION_BLOCK_HEADER_SIZE:
            return None
        page_rva, block_size = struct.unpack_from("<II", data, cursor)
        if (
            page_rva % _BASE_RELOCATION_PAGE_SIZE
            or block_size < _BASE_RELOCATION_BLOCK_HEADER_SIZE
            or block_size % 2
            or cursor + block_size > end
        ):
            return None
        entries_end = cursor + block_size
        for entry_offset in range(cursor + _BASE_RELOCATION_BLOCK_HEADER_SIZE, entries_end, 2):
            entry = struct.unpack_from("<H", data, entry_offset)[0]
            relocation_type = entry >> 12
            if relocation_type == 0:  # IMAGE_REL_BASED_ABSOLUTE is padding.
                continue
            address = page_rva + (entry & _BASE_RELOCATION_OFFSET_MASK)
            if address > _PE_RVA_MAX:
                return None
            addresses.add(address)
        cursor = entries_end
    return addresses


def parse_coff_header(coff_header: bytes) -> dict[str, int]:
    """Extract the COFF file-header fields the loader needs."""
    (
        machine,
        num_sections,
        timestamp,
        _ptr_symbols,
        _num_symbols,
        size_optional,
        characteristics,
    ) = struct.unpack("<HHIIIHH", coff_header)
    return {
        "machine": machine,
        "num_sections": num_sections,
        "timestamp": timestamp,
        "size_optional": size_optional,
        "characteristics": characteristics,
    }


def parse_optional_header(optional_header: bytes, is_pe32_plus: bool) -> dict[str, int]:
    """Extract the optional-header fields the loader needs."""
    if is_pe32_plus:
        optional_format = "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII"
        optional_size = 112
    else:
        optional_format = "<HBBIIIII4xIIIHHHHHHIIIIHHIIIIII"
        optional_size = 96

    (
        _magic,
        _major_linker,
        _minor_linker,
        _size_code,
        _size_init_data,
        _size_uninit_data,
        entry_point,
        _base_code,
        image_base,
        section_alignment,
        file_alignment,
        _major_os,
        _minor_os,
        _major_image,
        _minor_image,
        _major_subsys,
        _minor_subsys,
        _win32_version,
        _size_image,
        size_headers,
        _checksum_offset_raw,
        _subsystem,
        _dll_characteristics,
        _size_stack_reserve,
        _size_stack_commit,
        _size_heap_reserve,
        _size_heap_commit,
        _loader_flags,
        num_rva_sizes,
    ) = struct.unpack(optional_format, optional_header[:optional_size])

    directory_offset = _PE32_PLUS_OPTIONAL_HEADER_SIZE if is_pe32_plus else _PE32_OPTIONAL_HEADER_SIZE
    relocation_directory_offset = directory_offset + _BASE_RELOCATION_DIRECTORY_INDEX * _DATA_DIRECTORY_ENTRY_SIZE
    relocation_rva = 0
    relocation_size = 0
    if num_rva_sizes > _BASE_RELOCATION_DIRECTORY_INDEX:
        if len(optional_header) < relocation_directory_offset + _DATA_DIRECTORY_ENTRY_SIZE:
            raise ValueError("truncated PE data-directory table")
        relocation_rva, relocation_size = struct.unpack_from("<II", optional_header, relocation_directory_offset)

    return {
        "entry_point": entry_point,
        "image_base": image_base,
        "section_alignment": section_alignment,
        "file_alignment": file_alignment,
        "num_data_directories": num_rva_sizes,
        "size_headers": size_headers,
        "base_relocation_rva": relocation_rva,
        "base_relocation_size": relocation_size,
    }


def parse_pe_section_entry(section: bytes) -> dict[str, Any]:
    """Parse one 40-byte PE section header into a section dict."""
    name = section[0:8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
    (
        virtual_size,
        virtual_address,
        raw_size,
        raw_ptr,
        _ptr_relocs,
        _ptr_linenos,
        _num_relocs,
        _num_linenos,
        characteristics,
    ) = struct.unpack("<IIIIIIHHI", section[8:40])

    max_section_size = 0x10000000  # 256 MB
    virtual_size = min(virtual_size, max_section_size)
    raw_size = min(raw_size, max_section_size)

    return {
        "name": name,
        "virtual_address": virtual_address,
        "size": max(virtual_size, raw_size),
        "raw_size": raw_size,
        "offset": raw_ptr,
        "characteristics": characteristics,
    }
