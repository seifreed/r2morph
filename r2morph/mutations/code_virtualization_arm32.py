"""A minimal, opt-in PE ARMNT Thumb virtual-machine patch backend.

This module deliberately does not advertise target support or select functions.
The caller must prove that the entry and executable cave are safe. The bounded
backend translates exactly ``MOVS r0, #imm8`` into a two-opcode bytecode stream
interpreted by a small Thumb stub. It preserves AAPCS callee-saved registers,
SP and LR; APSR flags are caller-clobbered by AAPCS.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_THUMB_NOP = b"\x00\xbf"
_VM_OP_MOV_R0_IMM8 = 1
_VM_OP_END = 0
_IMM8_MASK = 0xFF
_ENTRY_PATCH_SIZE = 4
_THUMB_MOVS_R0_OPCODE = 0x2000
_DWORD_MAX = 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class ThumbVmPatch:
    """Validated byte ranges and replacements for one bounded VM patch."""

    entry_address: int
    entry_original: bytes
    entry_replacement: bytes
    cave_address: int
    cave_original: bytes
    cave_replacement: bytes
    continuation_address: int
    runtime_bias: int


def _encode_thumb_wide_branch(address: int, target: int) -> bytes | None:
    """Encode a Thumb-2 B.W with an even signed 25-bit PC-relative offset."""
    displacement = target - (address + 4)
    if address & 1 or target & 1 or displacement & 1 or not -(1 << 24) <= displacement <= (1 << 24) - 2:
        return None
    immediate = displacement & 0x01FFFFFF
    sign = (immediate >> 24) & 1
    i1 = (immediate >> 23) & 1
    i2 = (immediate >> 22) & 1
    j1 = 1 ^ i1 ^ sign
    j2 = 1 ^ i2 ^ sign
    first = 0xF000 | (sign << 10) | ((immediate >> 12) & 0x03FF)
    second = 0x9000 | (j1 << 13) | (j2 << 11) | ((immediate >> 1) & 0x07FF)
    return first.to_bytes(2, "little") + second.to_bytes(2, "little")


def _build_thumb_vm_stub(
    cave_address: int,
    continuation_address: int,
    runtime_bias: int,
    immediate: int,
) -> bytes | None:
    """Build a real bytecode interpreter for MOV_R0_IMM8 and END."""
    runtime_continuation = continuation_address + runtime_bias
    if (
        cave_address % 4
        or continuation_address & 1
        or not 0 <= immediate <= _IMM8_MASK
        or not 0 <= runtime_continuation <= _DWORD_MAX
    ):
        return None
    bytecode_address = cave_address + runtime_bias + 32
    if not 0 <= bytecode_address <= _DWORD_MAX:
        return None
    # LDR r1,[pc,#20]; loop: LDRB r2,[r1]; ADDS r1,#1; CMP r2,#0;
    # BEQ done; LDRB r0,[r1]; ADDS r1,#1; B loop; done: LDR r3,[pc,#8];
    # BX r3. The bytecode is generated internally and contains only MOV and END.
    code = bytes.fromhex("05490a780131002a02d008780131f8e7024b184700bf00bf")
    stub = code + bytecode_address.to_bytes(4, "little") + (runtime_continuation | 1).to_bytes(4, "little")
    stub += bytes((_VM_OP_MOV_R0_IMM8, immediate, _VM_OP_END))
    if len(stub) & 1:
        stub += b"\x00"
    return stub


def build_thumb_vm_patch(  # noqa: PLR0911, PLR0913
    *,
    entry_address: int,
    continuation_address: int,
    cave_address: int,
    runtime_bias: int,
    entry_original: bytes,
    cave_original: bytes,
) -> ThumbVmPatch | None:
    """Build a patch only for MOVS r0,#imm8; NOP with a verified NOP cave.

    The entry replacement is four bytes, so the supplied continuation must be
    exactly the byte after that window. Entry and cave addresses use the
    caller's binary read/write coordinate system (RVA or VA); ``runtime_bias``
    maps those coordinates to absolute runtime addresses embedded in the stub.
    """
    if (
        entry_address & 1
        or continuation_address != entry_address + _ENTRY_PATCH_SIZE
        or len(entry_original) != _ENTRY_PATCH_SIZE
    ):
        return None
    if cave_address % 4:
        return None
    mov_imm = int.from_bytes(entry_original[:2], "little")
    if mov_imm & 0xFF00 != _THUMB_MOVS_R0_OPCODE or entry_original[2:] != _THUMB_NOP:
        return None
    immediate = mov_imm & _IMM8_MASK
    stub = _build_thumb_vm_stub(cave_address, continuation_address, runtime_bias, immediate)
    if stub is None or len(cave_original) < len(stub):
        return None
    cave_original = cave_original[: len(stub)]
    if any(cave_original[offset : offset + 2] != _THUMB_NOP for offset in range(0, len(stub), 2)):
        return None
    if entry_address < cave_address + len(stub) and cave_address < continuation_address:
        return None
    branch = _encode_thumb_wide_branch(entry_address, cave_address)
    if branch is None:
        return None
    return ThumbVmPatch(
        entry_address=entry_address,
        entry_original=bytes(entry_original),
        entry_replacement=branch,
        cave_address=cave_address,
        cave_original=bytes(cave_original),
        cave_replacement=stub,
        continuation_address=continuation_address,
        runtime_bias=runtime_bias,
    )


def apply_thumb_vm_patch(binary: Any, patch: ThumbVmPatch) -> bool:  # noqa: PLR0911
    """Apply a prevalidated patch and restore both ranges on any failed write.

    ``binary`` must implement the project's read_bytes/write_bytes interface.
    Changes remain in the caller's in-memory Binary until its normal save path.
    """
    verified = build_thumb_vm_patch(
        entry_address=patch.entry_address,
        continuation_address=patch.continuation_address,
        cave_address=patch.cave_address,
        runtime_bias=patch.runtime_bias,
        entry_original=patch.entry_original,
        cave_original=patch.cave_original,
    )
    if verified != patch:
        return False
    if binary.read_bytes(patch.entry_address, len(patch.entry_original)) != patch.entry_original:
        return False
    if binary.read_bytes(patch.cave_address, len(patch.cave_original)) != patch.cave_original:
        return False
    try:
        if not binary.write_bytes(patch.cave_address, patch.cave_replacement):
            return _rollback_or_raise(binary, patch)
        if binary.read_bytes(patch.cave_address, len(patch.cave_replacement)) != patch.cave_replacement:
            return _rollback_or_raise(binary, patch)
        if not binary.write_bytes(patch.entry_address, patch.entry_replacement):
            return _rollback_or_raise(binary, patch)
        if binary.read_bytes(patch.entry_address, len(patch.entry_replacement)) != patch.entry_replacement:
            return _rollback_or_raise(binary, patch)
        return True
    except Exception as error:
        if not _restore(binary, patch):
            raise RuntimeError("ARM32 Thumb CodeVirtualization rollback verification failed") from error
        return False


def _rollback_or_raise(binary: Any, patch: ThumbVmPatch) -> bool:
    if not _restore(binary, patch):
        raise RuntimeError("ARM32 Thumb CodeVirtualization rollback verification failed")
    return False


def _restore(binary: Any, patch: ThumbVmPatch) -> bool:
    entry_write_ok = bool(binary.write_bytes(patch.entry_address, patch.entry_original))
    cave_write_ok = bool(binary.write_bytes(patch.cave_address, patch.cave_original))
    return (
        entry_write_ok
        and cave_write_ok
        and binary.read_bytes(patch.entry_address, len(patch.entry_original)) == patch.entry_original
        and binary.read_bytes(patch.cave_address, len(patch.cave_original)) == patch.cave_original
    )
