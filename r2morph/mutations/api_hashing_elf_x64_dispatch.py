"""Build bounded x86-64 ELF runtime dispatch tables for API hashes."""

from __future__ import annotations

_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_ENTRY_STUB_SIZE = 11
_DISPATCHER_SIZE = 44
_TABLE_ENTRY_SIZE = 8


def build_elf_x64_hash_dispatcher(cave_address: int, bindings: list[tuple[int, int]]) -> tuple[bytes, list[int]]:
    """Build per-hash entry stubs, a shared dispatcher, and relative PLT targets.

    Each binding is ``(hash, plt_address)``. Runtime code uses the hash value
    passed by an entry stub to select its corresponding existing PLT target.
    Relative table targets keep the code valid in both ET_EXEC and PIE images.
    """
    if not bindings:
        raise ValueError("at least one API hash binding is required")
    hashes = [hash_value & 0xFFFFFFFF for hash_value, _target in bindings]
    if len(set(hashes)) != len(hashes):
        raise ValueError("API hash collisions cannot be dispatched safely")

    dispatcher_address = cave_address + _ENTRY_STUB_SIZE * len(bindings)
    table_address = dispatcher_address + _DISPATCHER_SIZE
    code = bytearray()
    entry_addresses: list[int] = []

    for index, hash_value in enumerate(hashes):
        entry_address = cave_address + index * _ENTRY_STUB_SIZE
        entry_addresses.append(entry_address)
        jump_address = entry_address + 6
        displacement = dispatcher_address - (jump_address + 5)
        if not _SIGNED_32_MIN <= displacement <= _SIGNED_32_MAX:
            raise ValueError("dispatcher is outside the entry stub's rel32 range")
        code.extend(b"\x41\xbb" + hash_value.to_bytes(4, "little"))
        code.extend(b"\xe9" + displacement.to_bytes(4, "little", signed=True))

    # Save RCX because it carries the fourth System V integer argument. RAX,
    # including AL's variadic-argument count, is never modified by dispatch.
    dispatcher = bytearray(
        b"\x51"  # push rcx
        + b"\xb9"
        + len(bindings).to_bytes(4, "little")  # mov ecx, binding count
        + b"\x4c\x8d\x15"
        + (table_address - (dispatcher_address + 13)).to_bytes(4, "little", signed=True)
        + b"\x45\x3b\x1a"  # cmp r11d, dword ptr [r10]
        + b"\x0f\x84\x0b\x00\x00\x00"  # je found
        + b"\x49\x83\xc2\x08"  # add r10, 8
        + b"\xff\xc9"  # dec ecx
        + b"\x75\xef"  # jnz loop
        + b"\x59\x0f\x0b"  # pop rcx; ud2 (unmatched hash)
        + b"\x4d\x63\x5a\x04"  # found: movsxd r11, dword ptr [r10+4]
        + b"\x4d\x01\xd3"  # add r11, r10
        + b"\x59\x41\xff\xe3"  # pop rcx; jmp r11
    )
    if len(dispatcher) != _DISPATCHER_SIZE:
        raise AssertionError("ELF x86-64 dispatcher size contract changed")
    code.extend(dispatcher)

    for hash_value, target_address in zip(hashes, (target for _hash, target in bindings), strict=True):
        row_address = cave_address + len(code)
        target_displacement = target_address - row_address
        if not _SIGNED_32_MIN <= target_displacement <= _SIGNED_32_MAX:
            raise ValueError("PLT target is outside the dispatch table's rel32 range")
        code.extend(hash_value.to_bytes(4, "little"))
        code.extend(target_displacement.to_bytes(4, "little", signed=True))

    return bytes(code), entry_addresses


__all__ = ["build_elf_x64_hash_dispatcher"]
