"""Executable checks for the isolated AArch64 preview VM backend."""

# ruff: noqa: S101

from __future__ import annotations

import struct

import pytest

pytest.importorskip("unicorn")
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X29,
)

from r2morph.mutations.code_virtualization_aarch64 import (
    build_branch,
    build_vm_blob,
    decode_leaf_run,
    decode_run,
)

_PAGE = 0x1000
_ENTRY = 0x10000
_CAVE = 0x20000
_EXIT = 0x30000


def _run(code: bytes, *, cave: bytes | None = None, entry: int = _ENTRY) -> dict[str, int]:
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for address in (_ENTRY, _CAVE, _EXIT):
        emu.mem_map(address, _PAGE)
    emu.mem_write(_ENTRY, code)
    if cave is not None:
        emu.mem_write(_CAVE, cave)
    emu.reg_write(UC_ARM64_REG_X0, 0xA5A5_1357)
    emu.reg_write(UC_ARM64_REG_SP, 0x80000)
    emu.reg_write(UC_ARM64_REG_LR, _EXIT)
    emu.reg_write(UC_ARM64_REG_NZCV, 0xA000_0000)
    preserved = (
        (UC_ARM64_REG_X19, 0x1919),
        (UC_ARM64_REG_X20, 0x2020),
        (UC_ARM64_REG_X21, 0x2121),
        (UC_ARM64_REG_X29, 0x2929),
    )
    for register, value in preserved:
        emu.reg_write(register, value)
    emu.emu_start(entry, _EXIT, count=1000)
    return {
        "x0": emu.reg_read(UC_ARM64_REG_X0),
        "sp": emu.reg_read(UC_ARM64_REG_SP),
        "nzcv": emu.reg_read(UC_ARM64_REG_NZCV),
        "x19": emu.reg_read(UC_ARM64_REG_X19),
        "x20": emu.reg_read(UC_ARM64_REG_X20),
        "x21": emu.reg_read(UC_ARM64_REG_X21),
        "x29": emu.reg_read(UC_ARM64_REG_X29),
        "lr": emu.reg_read(UC_ARM64_REG_LR),
        "pc": emu.reg_read(UC_ARM64_REG_PC),
    }


def test_arm64_vm_matches_native_leaf_output_abi_and_flags() -> None:
    native_ops = [0x52824680, 0x72AACF00, 0x11008000, 0x51000C00]
    ops = decode_leaf_run(native_ops, 0xD65F03C0)
    assert ops is not None
    cave = build_vm_blob(ops, _CAVE, _ENTRY + len(native_ops) * 4)
    trampoline = build_branch(_ENTRY, _CAVE)

    native = _run(b"".join(struct.pack("<I", word) for word in native_ops) + struct.pack("<I", 0xD65F03C0))
    source = trampoline + b"\x1f\x20\x03\xd5" * (len(native_ops) - 1) + struct.pack("<I", 0xD65F03C0)
    virtualized = _run(source, cave=cave, entry=_ENTRY)
    assert virtualized == native


@pytest.mark.parametrize(
    "word",
    [
        0x52800021,  # MOVZ W1, #1
        0x72800020,  # MOVK W0, #1, LSL #0
        0x31000400,  # ADDS W0, W0, #1 (flags are live)
        0x11400000,  # ADD W0, W0, #4096 (LSL #12)
        0xD2800020,  # MOVZ X0, #1 (sf=1)
        0xF2A00020,  # MOVK X0, #1, LSL #16 (sf=1)
        0x91000400,  # ADD X0, X0, #1 (sf=1)
        0xD1000400,  # SUB X0, X0, #1 (sf=1)
    ],
)
def test_arm64_decoder_rejects_out_of_subset_instruction(word: int) -> None:
    assert decode_run([0x52800020, word]) is None


def test_arm64_vm_rejects_invalid_run_lengths_and_branch_ranges() -> None:
    assert decode_run([0x52800020]) is None
    assert decode_run([0x52800020] * 65) is None
    with pytest.raises(ValueError, match="imm26"):
        build_branch(_ENTRY, 0x10000000)


def test_arm64_vm_requires_a_complete_leaf_return() -> None:
    words = [0x52800020, 0x11000400]
    assert decode_leaf_run(words, 0xD65F03C0) is not None
    assert decode_leaf_run(words, 0xD65F03E0) is None  # ret xzr
    assert decode_leaf_run(words, 0x14000000) is None  # branch, not return
