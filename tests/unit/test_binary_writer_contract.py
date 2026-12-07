import struct
from pathlib import Path

import pytest

from r2morph.core.writer import BinaryWriter
from tests._doubles.scripted_r2_binary import ScriptedR2Binary
from tests.utils.assertions import expect

_EXPECTED_BINARY_PATH_READ_BYTES_3_144 = 0x90
_EXPECTED_MUTATED_BYTE = 0x90
_PE_ADDRESS = 0x1002
_PE_FILE_OFFSET = 0x202


def _pe_image(pe32_plus: bool, image_base: int) -> bytes:
    image = bytearray(0x400)
    image[:2] = b"MZ"
    pe_offset = 0x80
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset : pe_offset + 4] = b"PE\0\0"
    optional_size = 0xF0 if pe32_plus else 0xE0
    struct.pack_into("<H", image, pe_offset + 4 + 16, optional_size)
    optional_header = pe_offset + 24
    struct.pack_into("<H", image, optional_header, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<Q" if pe32_plus else "<I", image, optional_header + (24 if pe32_plus else 28), image_base)
    return bytes(image)


def test_binary_writer_verified_disassembler_write_increments_counter(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 8)
    scripted = ScriptedR2Binary({"p8": "90"})
    writer = BinaryWriter(scripted.r2, binary_path, writable=True)

    expect(not (writer.write_bytes(0x1000, b"\x90") is not True))
    expect(writer.get_mutation_counter() == 1)


def test_binary_writer_failed_disassembler_write_uses_resolved_file_offset(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 8)
    scripted = ScriptedR2Binary({"p8": "00"})
    writer = BinaryWriter(scripted.r2, binary_path, writable=True)

    expect(not (writer.write_bytes(0x1000, b"\x90", lambda _address: 3) is not True))
    expect(binary_path.read_bytes()[3] == _EXPECTED_BINARY_PATH_READ_BYTES_3_144)


def test_binary_writer_rejects_write_outside_known_sections(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.bin"
    binary_path.write_bytes(b"\x00" * 8)
    scripted = ScriptedR2Binary({"p8": "90"})
    writer = BinaryWriter(scripted.r2, binary_path, writable=True)

    expect(not (writer.write_bytes(0x2000, b"\x90", sections=[{"vaddr": 0x1000, "vsize": 8}]) is not False))
    expect(writer.get_mutation_counter() == 0)


@pytest.mark.parametrize(("pe32_plus", "image_base"), [(False, 0x400000), (True, 0x140000000)])
@pytest.mark.parametrize("section_uses_va", [False, True])
def test_binary_writer_resolves_pe_rva_and_absolute_section_addresses(
    tmp_path: Path, pe32_plus: bool, image_base: int, section_uses_va: bool
) -> None:
    binary_path = tmp_path / "sample.exe"
    original = _pe_image(pe32_plus, image_base)
    binary_path.write_bytes(original)
    scripted = ScriptedR2Binary({"p8": "00"})
    writer = BinaryWriter(scripted.r2, binary_path, writable=True)
    section_vaddr = 0x1000 + (image_base if section_uses_va else 0)
    scripted.r2.cmdj = lambda _command: [
        {"name": ".text", "vaddr": section_vaddr, "paddr": _PE_FILE_OFFSET - 2, "size": 0x100}
    ]

    expect(writer.write_bytes(_PE_ADDRESS, b"\x90"))
    updated = binary_path.read_bytes()
    expect(len(updated) == len(original))
    expect(updated[_PE_FILE_OFFSET] == _EXPECTED_MUTATED_BYTE)
    expect(updated[:_PE_FILE_OFFSET] == original[:_PE_FILE_OFFSET])
    expect(updated[_PE_FILE_OFFSET + 1 :] == original[_PE_FILE_OFFSET + 1 :])


def test_binary_writer_rejects_ambiguous_or_out_of_file_pe_offsets(tmp_path: Path) -> None:
    binary_path = tmp_path / "sample.exe"
    original = _pe_image(False, 0x400000)
    binary_path.write_bytes(original)
    scripted = ScriptedR2Binary({"p8": "90"})
    writer = BinaryWriter(scripted.r2, binary_path, writable=True)
    scripted.r2.cmdj = lambda _command: [
        {"name": ".text", "vaddr": 0x1000, "paddr": 0x200, "size": 0x100},
        {"name": ".other", "vaddr": 0x401000, "paddr": 0x1FF, "size": 0x100},
    ]

    expect(not writer.write_bytes(_PE_ADDRESS, b"\x90"))
    expect(binary_path.read_bytes() == original)
    scripted.r2.cmdj = lambda _command: [{"name": ".text", "vaddr": 0x401000, "paddr": 0x3FD, "size": 0x100}]
    expect(not writer.write_bytes(_PE_ADDRESS, b"\x90\x90"))
    expect(binary_path.read_bytes() == original)
    expect(writer.get_mutation_counter() == 0)
