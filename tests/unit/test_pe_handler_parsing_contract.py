import struct
from pathlib import Path

from r2morph.platform.pe_handler_parsing import (
    calculate_pe_checksum,
    get_checksum_offset,
    get_sections_fallback,
    parse_coff_header,
    parse_optional_header,
    parse_pe_section_entry,
    read_pe_header,
)
from tests.utils.assertions import expect

_EXPECTED_COFF_NUM_SECTIONS_3 = 3
_EXPECTED_OPT_ENTRY_POINT_4096 = 0x1000
_EXPECTED_SEC_SIZE_4096 = 0x1000
_EXPECTED_SIZE_HEADERS_512 = 0x200
_EXPECTED_RELOCATION_RVA = 0x3000
_EXPECTED_RELOCATION_SIZE = 0x100


_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_PE_BINARY = _REPO_ROOT / "fixtures" / "dataset" / "pe_x86_64.exe"


def test_pe_handler_parsing_round_trip() -> None:
    coff_header = (
        b"\x4c\x01"
        + b"\x03\x00"
        + b"\x01\x02\x03\x04"
        + b"\x05\x06\x07\x08"
        + b"\x09\x0a\x0b\x0c"
        + b"\xe0\x00"
        + b"\x02\x01"
    )
    optional_header = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,
        14,
        0,
        0x1000,
        0x2000,
        0,
        0x1000,
        0,
        0x140000000,
        0x1000,
        0x200,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x4000,
        0x200,
        0,
        3,
        0x8540,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    optional_header_with_directories = bytearray(optional_header + b"\0" * (16 * 8))
    struct.pack_into("<II", optional_header_with_directories, 112 + (5 * 8), 0x3000, 0x100)
    section = (
        b".text\x00\x00\x00"
        + b"\x00\x10\x00\x00"
        + b"\x00\x20\x00\x00"
        + b"\x00\x08\x00\x00"
        + b"\x00\x04\x00\x00"
        + b"\x00\x00\x00\x00"
        + b"\x00\x00\x00\x00"
        + b"\x00\x00"
        + b"\x00\x00"
        + b"\x20\x00\x00\x60"
    )

    coff = parse_coff_header(coff_header)
    opt = parse_optional_header(bytes(optional_header_with_directories), True)
    sec = parse_pe_section_entry(section)
    header = read_pe_header(_PE_BINARY)

    expect(coff["num_sections"] == _EXPECTED_COFF_NUM_SECTIONS_3)
    expect(opt["entry_point"] == _EXPECTED_OPT_ENTRY_POINT_4096)
    expect(opt["base_relocation_rva"] == _EXPECTED_RELOCATION_RVA)
    expect(opt["base_relocation_size"] == _EXPECTED_RELOCATION_SIZE)
    expect(sec["name"] == ".text")
    expect(sec["size"] == _EXPECTED_SEC_SIZE_4096)
    expect(header is not None)
    expect(header["checksum_offset"] == header["optional_header_offset"] + 64)
    expect(get_checksum_offset(_PE_BINARY) == header["checksum_offset"])
    expect(not (calculate_pe_checksum(_PE_BINARY) < 0))
    expect(not (len(get_sections_fallback(_PE_BINARY)) < 1))


def test_parses_pe32_base_relocation_directory() -> None:
    optional_header = bytearray(96 + 16 * 8)
    struct.pack_into("<H", optional_header, 0, 0x10B)
    struct.pack_into("<I", optional_header, 60, 0x200)
    struct.pack_into("<I", optional_header, 92, 16)
    struct.pack_into("<II", optional_header, 96 + 5 * 8, 0x3000, 0x100)

    parsed = parse_optional_header(bytes(optional_header), False)

    expect(parsed["size_headers"] == _EXPECTED_SIZE_HEADERS_512)
    expect(parsed["base_relocation_rva"] == _EXPECTED_RELOCATION_RVA)
    expect(parsed["base_relocation_size"] == _EXPECTED_RELOCATION_SIZE)
