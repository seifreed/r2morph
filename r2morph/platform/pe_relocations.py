"""Helpers for safely editing PE base-relocation entries."""

from __future__ import annotations

import struct

_RELOCATION_BLOCK_HEADER_SIZE = 8
_RELOCATION_ENTRY_SIZE = 2
_RELOCATION_TYPE_SHIFT = 12
_RELOCATION_OFFSET_MASK = 0x0FFF
_IMAGE_REL_BASED_ABSOLUTE = 0
_IMAGE_REL_BASED_HIGHLOW = 3


def find_pe32_relocation_entry(
    relocation_data: bytes, relocation_rva: int, target_rva: int, *, expected_type: int = 3
) -> tuple[int, bytes] | None:
    """Return the directory RVA and original bytes for one relocation entry.

    ``expected_type`` defaults to IMAGE_REL_BASED_HIGHLOW. A matching entry
    with another type, duplicate entries, or a malformed block is rejected.
    ABSOLUTE entries are padding and never match a relocation target.
    """
    if relocation_rva < 0 or target_rva < 0:
        raise ValueError("PE relocation RVAs must be non-negative")

    cursor = 0
    found: tuple[int, bytes] | None = None
    while cursor < len(relocation_data):
        remaining = len(relocation_data) - cursor
        if remaining < _RELOCATION_BLOCK_HEADER_SIZE:
            if any(relocation_data[cursor:]):
                raise ValueError("truncated PE base-relocation block header")
            break

        page_rva, block_size = struct.unpack_from("<II", relocation_data, cursor)
        if page_rva == 0 and block_size == 0 and not any(relocation_data[cursor:]):
            break
        if (
            block_size < _RELOCATION_BLOCK_HEADER_SIZE
            or block_size > remaining
            or (block_size - _RELOCATION_BLOCK_HEADER_SIZE) % _RELOCATION_ENTRY_SIZE
        ):
            raise ValueError("invalid PE base-relocation block size")

        for entry_offset in range(cursor + _RELOCATION_BLOCK_HEADER_SIZE, cursor + block_size, _RELOCATION_ENTRY_SIZE):
            entry = struct.unpack_from("<H", relocation_data, entry_offset)[0]
            relocation_type = entry >> _RELOCATION_TYPE_SHIFT
            target = page_rva + (entry & _RELOCATION_OFFSET_MASK)
            if relocation_type == _IMAGE_REL_BASED_ABSOLUTE or target != target_rva:
                continue
            if relocation_type != expected_type or relocation_type != _IMAGE_REL_BASED_HIGHLOW:
                raise ValueError("PE call-site relocation has an unexpected type")
            if found is not None:
                raise ValueError("duplicate PE base-relocation entries target the call site")
            found = (relocation_rva + entry_offset, relocation_data[entry_offset : entry_offset + 2])
        cursor += block_size

    return found


def disable_pe32_relocation_entry(entry: bytes) -> bytes:
    """Convert a HIGHLOW relocation entry to ABSOLUTE padding in-place."""
    if len(entry) != _RELOCATION_ENTRY_SIZE:
        raise ValueError("a PE base-relocation entry must be two bytes")
    value = struct.unpack("<H", entry)[0]
    if value >> _RELOCATION_TYPE_SHIFT != _IMAGE_REL_BASED_HIGHLOW:
        raise ValueError("only HIGHLOW PE base-relocation entries can be disabled")
    return struct.pack("<H", value & _RELOCATION_OFFSET_MASK)
