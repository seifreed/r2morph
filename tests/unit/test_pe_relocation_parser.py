from __future__ import annotations

import struct
from pathlib import Path

from r2morph.platform.pe_handler_parsing import (
    get_sections_fallback,
    read_pe_base_relocation_addresses,
    read_pe_header,
)
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "block_reordering_pe_arm64.exe"
_DATA_DIRECTORY_BASE_RELOCATION_INDEX = 5
_PE32_PLUS_DATA_DIRECTORY_OFFSET = 112
_DATA_DIRECTORY_ENTRY_SIZE = 8


def _write_relocation_directory(path: Path, rva: int, payload: bytes) -> None:
    data = bytearray(_FIXTURE.read_bytes())
    header = read_pe_header(_FIXTURE)
    if header is None:
        raise ValueError("PE relocation fixture has no readable header")
    optional_header_offset = int(header["optional_header_offset"])
    directory_offset = (
        optional_header_offset
        + _PE32_PLUS_DATA_DIRECTORY_OFFSET
        + _DATA_DIRECTORY_BASE_RELOCATION_INDEX * _DATA_DIRECTORY_ENTRY_SIZE
    )
    struct.pack_into("<II", data, directory_offset, rva, len(payload))

    section = next(
        (
            section
            for section in get_sections_fallback(_FIXTURE)
            if int(section["virtual_address"]) <= rva < int(section["virtual_address"]) + int(section["raw_size"])
        ),
        None,
    )
    if section is not None:
        file_offset = int(section["offset"]) + rva - int(section["virtual_address"])
        data[file_offset : file_offset + len(payload)] = payload
    path.write_bytes(data)


def test_base_relocation_parser_treats_absent_directory_as_valid_empty() -> None:
    result = read_pe_base_relocation_addresses(_FIXTURE)

    expect(result == (set(), 0x140000000), result)


def test_base_relocation_parser_reads_rvas_without_lief(tmp_path: Path) -> None:
    path = tmp_path / _FIXTURE.name
    payload = struct.pack("<IIHH", 0x1000, 12, 0xA020, 0)
    _write_relocation_directory(path, 0x2100, payload)

    result = read_pe_base_relocation_addresses(path)
    expect(result == ({0x1020}, 0x140000000), result)


def test_base_relocation_parser_fails_closed_for_invalid_blocks(tmp_path: Path) -> None:
    path = tmp_path / _FIXTURE.name
    _write_relocation_directory(path, 0x2100, struct.pack("<II", 0x1000, 10))

    expect(read_pe_base_relocation_addresses(path) is None, "invalid relocation blocks were accepted")


def test_base_relocation_parser_fails_closed_for_unmapped_directory(tmp_path: Path) -> None:
    path = tmp_path / _FIXTURE.name
    _write_relocation_directory(path, 0x7000, struct.pack("<II", 0x1000, 8))

    expect(read_pe_base_relocation_addresses(path) is None, "unmapped relocation directory was accepted")
