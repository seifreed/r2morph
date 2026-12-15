"""Characterization of MachOHandler._parse_macho_basic on a real arm64 binary.

_parse_macho_basic is the LIEF-free fallback parser. It is exercised here
directly against fixtures/dataset/macho_arm64 (a real thin arm64 Mach-O) so the magic
detection and load-command parsing can be refactored without changing
observable output. No mocks (CLAUDE.md sec.4): the real handler parses a real
on-disk binary.
"""

import struct
from pathlib import Path

import pytest

from r2morph.platform import macho_handler
from r2morph.platform.macho_handler import MachOHandler
from tests.utils.assertions import expect

_EXPECTED_LEN_COMMAND_NAMES_17 = 17
_EXPECTED_PAGEZERO_VIRTUAL_SIZE_4294967296 = 4294967296
_EXPECTED_TEXT_FILE_SIZE_16384 = 16384
_EXPECTED_TEXT_VIRTUAL_ADDRESS_4294967296 = 0x100000000
_EXPECTED_TEXT_VIRTUAL_SIZE_16384 = 16384
_LC_SEGMENT = 1
_MACHO32_HEADER_SIZE = 28
_SEGMENT32_SIZE = 56
_SECTION32_SIZE = 68


def _write_macho32_with_section(
    path: Path,
    *,
    nsects: int = 1,
    cmdsize: int | None = None,
    sizeofcmds: int | None = None,
    include_section: bool = True,
) -> None:
    section = struct.pack(
        "<16s16sIIIIIIIII",
        b"__text",
        b"__TEXT",
        0x1000,
        0x20,
        0x1000,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
    )
    section_data = section if include_section else b""
    actual_cmdsize = _SEGMENT32_SIZE + len(section_data) if cmdsize is None else cmdsize
    segment = (
        struct.pack(
            "<II16sIIIIIIII",
            _LC_SEGMENT,
            actual_cmdsize,
            b"__TEXT",
            0x1000,
            0x1000,
            0x1000,
            0x1000,
            7,
            5,
            nsects,
            0,
        )
        + section_data
    )
    commands_size = len(segment) if sizeofcmds is None else sizeofcmds
    header = b"\xce\xfa\xed\xfe" + struct.pack("<iiIIII", 12, 9, 2, 1, commands_size, 0)
    expect(len(header) == _MACHO32_HEADER_SIZE)
    path.write_bytes(header + segment)


def test_parse_macho_basic_real_arm64() -> None:
    handler = MachOHandler(Path("fixtures/dataset/macho_arm64"))

    commands, segments = handler._parse_macho_basic()

    command_names = [command["command"] for command in commands]
    expect(len(command_names) == _EXPECTED_LEN_COMMAND_NAMES_17)
    expect(command_names[:4] == ["LC_SEGMENT_64"] * 4)
    expect(not ("LC_SYMTAB" not in command_names))
    expect(not ("LC_DYSYMTAB" not in command_names))
    expect(not ("LC_UUID" not in command_names))
    expect(not ("LC_BUILD_VERSION" not in command_names))

    expect([segment["name"] for segment in segments] == ["__PAGEZERO", "__TEXT", "__DATA_CONST", "__LINKEDIT"])

    text = next(segment for segment in segments if segment["name"] == "__TEXT")
    expect(text["virtual_address"] == _EXPECTED_TEXT_VIRTUAL_ADDRESS_4294967296)
    expect(text["virtual_size"] == _EXPECTED_TEXT_VIRTUAL_SIZE_16384)
    expect(text["file_offset"] == 0)
    expect(text["file_size"] == _EXPECTED_TEXT_FILE_SIZE_16384)

    pagezero = next(segment for segment in segments if segment["name"] == "__PAGEZERO")
    expect(pagezero["virtual_address"] == 0)
    expect(pagezero["virtual_size"] == _EXPECTED_PAGEZERO_VIRTUAL_SIZE_4294967296)


def test_get_sections_fallback_parses_macho32_section_records(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(macho_handler, "lief", None)
    binary_path = tmp_path / "macho32"
    _write_macho32_with_section(binary_path)

    sections = MachOHandler(binary_path).get_sections()

    expect(
        sections
        == [
            {
                "name": "__text",
                "segment": "__TEXT",
                "virtual_address": 0x1000,
                "virtual_size": 0x20,
                "file_offset": 0x1000,
                "file_size": 0x20,
                "flags": 0x80000400,
            }
        ]
    )


@pytest.mark.parametrize(
    "case",
    [
        pytest.param((8, None, 1, True), id="segment-header-too-short"),
        pytest.param(
            (_SEGMENT32_SIZE + _SECTION32_SIZE, _SEGMENT32_SIZE, 1, True),
            id="command-exceeds-load-command-bound",
        ),
        pytest.param(
            (_SEGMENT32_SIZE + _SECTION32_SIZE, _SEGMENT32_SIZE + _SECTION32_SIZE + 1, 1, True),
            id="load-commands-exceed-file-bound",
        ),
        pytest.param((_SEGMENT32_SIZE, None, 1, False), id="nsects-exceeds-cmdsize"),
        pytest.param(
            (_SEGMENT32_SIZE + _SECTION32_SIZE - 4, None, 1, True),
            id="truncated-section",
        ),
    ],
)
def test_get_sections_fallback_rejects_macho32_section_bounds(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: tuple[int, int | None, int, bool],
) -> None:
    cmdsize, sizeofcmds, nsects, include_section = case
    monkeypatch.setattr(macho_handler, "lief", None)
    binary_path = tmp_path / "malformed-macho32"
    _write_macho32_with_section(
        binary_path,
        nsects=nsects,
        cmdsize=cmdsize,
        sizeofcmds=sizeofcmds,
        include_section=include_section,
    )

    expect(MachOHandler(binary_path).get_sections() == [])
