"""A deliberately small AArch64 bytecode VM used by preview integrations.

This module is independent of the x86-64 VM.  Its first supported program is
limited to 32-bit constant/arithmetic operations on W0, which keeps the
interpreter leaf-like: it does not touch SP, LR, callee-saved registers, or
NZCV.  Unsupported instructions are rejected before any binary writes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

_MAX_OPS: Final = 64
_MIN_OPS: Final = 2
_WORD_MAX: Final = 0xFFFFFFFF
_RET_X30: Final = 0xD65F03C0
_MOVZ_W_BASE: Final = 0x52800000
_MOVK_W_BASE: Final = 0x72800000
_ADD_W_IMM_BASE: Final = 0x11000000
_SUB_W_IMM_BASE: Final = 0x51000000
_OP_MOVZ: Final = 1
_OP_MOVK: Final = 2
_OP_ADD: Final = 3
_OP_SUB: Final = 4
_BYTECODE_START_WORD: Final = 28


@dataclass(frozen=True, slots=True)
class AArch64Op:
    """One validated operation in the W0-only VM subset."""

    opcode: int
    immediate: int

    def encode(self) -> bytes:
        return struct.pack("<I", (self.opcode << 24) | self.immediate)


def decode_instruction(word: int) -> AArch64Op | None:  # noqa: PLR0911
    """Decode only W0 MOVZ/MOVK/ADD/SUB immediate encodings."""
    if not 0 <= word <= _WORD_MAX:
        return None
    # All currently virtualized forms are explicitly W-register encodings.
    # The operation-class masks below otherwise ignore bit 31 (sf).
    if word & 0x80000000:
        return None

    rd = word & 0x1F
    rn = (word >> 5) & 0x1F

    # MOVZ W0, #imm16.  W-form and shift zero only.
    if word & 0x7F800000 == _MOVZ_W_BASE and rd == 0 and (word >> 21) & 0x3 == 0:
        return AArch64Op(_OP_MOVZ, (word >> 5) & 0xFFFF)

    # MOVK W0, #imm16, LSL #16.
    if word & 0x7F800000 == _MOVK_W_BASE and rd == 0 and (word >> 21) & 0x3 == 1:
        return AArch64Op(_OP_MOVK, (word >> 5) & 0xFFFF)

    # ADD/SUB W0, W0, #imm12 with S=0 and no LSL #12.
    if word & 0x7F000000 in {_ADD_W_IMM_BASE, _SUB_W_IMM_BASE} and rd == 0 and rn == 0:
        if (word >> 22) & 1:
            return None
        opcode = _OP_ADD if word & 0x7F000000 == _ADD_W_IMM_BASE else _OP_SUB
        return AArch64Op(opcode, (word >> 10) & 0xFFF)
    return None


def decode_run(words: list[int]) -> list[AArch64Op] | None:
    """Return bytecode ops only for a bounded, fully supported run."""
    if not _MIN_OPS <= len(words) <= _MAX_OPS:
        return None
    ops = [decode_instruction(word) for word in words]
    return [op for op in ops if op is not None] if all(op is not None for op in ops) else None


def decode_leaf_run(words: list[int], terminator: int) -> list[AArch64Op] | None:
    """Accept only a complete W0 arithmetic body ending immediately in RET.

    Callers must also prove that ``words`` begins at the function entry.  The
    restriction keeps this interpreter's caller-saved scratch clobbers from
    affecting live state used by later instructions in the same function.
    """
    if terminator != _RET_X30:
        return None
    return decode_run(words)


def _b(pc: int, target: int) -> int:
    delta = target - pc
    if delta & 3 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError("AArch64 B target is unaligned or outside imm26 range")
    return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)


def _b_cond(pc: int, target: int, condition: int = 0) -> int:
    delta = target - pc
    if delta & 3 or not -(1 << 20) <= delta < (1 << 20):
        raise ValueError("AArch64 conditional branch target is unaligned or outside imm19 range")
    return 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | condition


def _adr(rd: int, pc: int, target: int) -> int:
    delta = target - pc
    if not -(1 << 20) <= delta < (1 << 20):
        raise ValueError("AArch64 ADR target is outside imm21 range")
    encoded = delta & 0x1FFFFF
    return 0x10000000 | ((encoded & 3) << 29) | (((encoded >> 2) & 0x7FFFF) << 5) | rd


def _movz_w(rd: int, immediate: int) -> int:
    return 0x52800000 | ((immediate & 0xFFFF) << 5) | rd


def _imm(opcode: int, immediate: int) -> int:
    return (opcode << 24) | immediate


def build_vm_blob(ops: list[AArch64Op], blob_vaddr: int, continuation: int) -> bytes:
    """Build position-independent ARM64 interpreter plus validated bytecode."""
    if not _MIN_OPS <= len(ops) <= _MAX_OPS:
        raise ValueError("AArch64 VM requires between 2 and 64 operations")
    if any(
        op.opcode not in {_OP_MOVZ, _OP_MOVK, _OP_ADD, _OP_SUB}
        or not 0 <= op.immediate <= (0xFFF if op.opcode in {_OP_ADD, _OP_SUB} else 0xFFFF)
        for op in ops
    ):
        raise ValueError("invalid AArch64 VM operation")

    # Registers X9-X14 are AAPCS64 caller-saved.  No stack, link, callee-saved
    # register, or NZCV changes survive the interpreter.  The VM only writes
    # W0, matching the accepted native instruction subset.
    words = [
        0xD53B420E,  # mrs x14, nzcv
        0,  # adr x9, bytecode
        _movz_w(10, len(ops)),  # movz w10, #count
        0xB940012B,  # loop: ldr w11, [x9]
        0x91001129,  # add x9, x9, #4
        0x53187D6C,  # ubfx w12, w11, #24, #8
        0x53003D6D,  # ubfx w13, w11, #0, #16
        0x7100059F,  # cmp w12, #1
        0,  # b.eq op_movz
        0x7100099F,  # cmp w12, #2
        0,  # b.eq op_movk
        0x71000D9F,  # cmp w12, #3
        0,  # b.eq op_add
        0x7100119F,  # cmp w12, #4
        0,  # b.eq op_sub
        0xD4200000,  # brk #0 (unreachable for validated bytecode)
        0x2A0D03E0,  # op_movz: mov w0, w13
        0,  # b advance
        0x33103DA0,  # op_movk: bfi w0, w13, #16, #16
        0,  # b advance
        0x0B0D0000,  # op_add: add w0, w0, w13
        0,  # b advance
        0x4B0D0000,  # op_sub: sub w0, w0, w13
        0,  # b advance
        0x7100054A,  # advance: subs w10, w10, #1
        0,  # b.ne loop
        0xD51B420E,  # msr nzcv, x14
        0,  # b continuation
    ]
    loop = blob_vaddr + 3 * 4
    handlers = {1: blob_vaddr + 16 * 4, 2: blob_vaddr + 18 * 4, 3: blob_vaddr + 20 * 4, 4: blob_vaddr + 22 * 4}
    advance = blob_vaddr + 24 * 4
    bytecode = blob_vaddr + _BYTECODE_START_WORD * 4
    words[1] = _adr(9, blob_vaddr + 4, bytecode)
    for index, opcode in ((8, 1), (10, 2), (12, 3), (14, 4)):
        words[index] = _b_cond(blob_vaddr + index * 4, handlers[opcode])
    for index in (17, 19, 21, 23):
        words[index] = _b(blob_vaddr + index * 4, advance)
    words[25] = _b_cond(blob_vaddr + 25 * 4, loop, condition=1)
    words[27] = _b(blob_vaddr + 27 * 4, continuation)
    return b"".join(struct.pack("<I", word) for word in words) + b"".join(op.encode() for op in ops)


def build_branch(source: int, target: int) -> bytes:
    """Encode a four-byte AArch64 branch from a replaced function entry."""
    return struct.pack("<I", _b(source, target))
