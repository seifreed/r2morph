"""Contracts for PE base-relocation parsing and in-place deactivation."""

import struct

import pytest

from r2morph.platform.pe_relocations import disable_pe32_relocation_entry, find_pe32_relocation_entry
from tests.utils.assertions import expect


def _block(page_rva: int, *entries: int) -> bytes:
    block_size = 8 + len(entries) * 2
    if block_size % 4:
        entries = (*entries, 0)
        block_size += 2
    return struct.pack("<II", page_rva, block_size) + struct.pack(f"<{len(entries)}H", *entries)


def test_finds_highlow_entry_for_call_operand() -> None:
    relocation_rva = 0x3000
    data = _block(0x1000, 0x3234, 0)

    result = find_pe32_relocation_entry(data, relocation_rva, 0x1234)

    expect(result == (relocation_rva + 8, struct.pack("<H", 0x3234)))


def test_returns_none_when_call_operand_has_no_relocation() -> None:
    expect(find_pe32_relocation_entry(_block(0x1000, 0x3120, 0), 0x3000, 0x1234) is None)


@pytest.mark.parametrize("data", [b"\x01", struct.pack("<II", 0x1000, 7)])
def test_rejects_malformed_relocation_blocks(data: bytes) -> None:
    with pytest.raises(ValueError):
        find_pe32_relocation_entry(data, 0x3000, 0x1234)


def test_rejects_unexpected_or_duplicate_call_operand_relocations() -> None:
    with pytest.raises(ValueError, match="unexpected type"):
        find_pe32_relocation_entry(_block(0x1000, 0x2234, 0), 0x3000, 0x1234)

    with pytest.raises(ValueError, match="duplicate"):
        find_pe32_relocation_entry(_block(0x1000, 0x3234, 0x3234), 0x3000, 0x1234)


def test_disables_highlow_entry_without_changing_its_offset() -> None:
    expect(disable_pe32_relocation_entry(struct.pack("<H", 0x3234)) == struct.pack("<H", 0x0234))
