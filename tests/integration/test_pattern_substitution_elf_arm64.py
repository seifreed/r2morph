"""Bounded ELF AArch64 evidence for the zero-register pattern rewrite."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_FUNCTIONS = """.text
.global _start
.type _start,%function
_start:
    b .
.size _start, .-_start
.global transform
.type transform,%function
transform:
    mov x8, xzr
    add x0, x0, x8
    .rept 3
    nop
    .endr
    ret
.size transform, .-transform
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "pattern_arm64.s"
    object_file = tmp_path / "pattern_arm64.o"
    binary_path = tmp_path / "pattern_arm64.elf"
    source.write_text(_FUNCTIONS, encoding="ascii")

    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires clang and ld.lld")
    run_command(
        [clang, "--target=aarch64-linux-gnu", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", str(object_file), "-o", str(binary_path)],
        check=True,
        text=True,
    )
    return binary_path


def _run_arm64_function(code: bytes, address: int, value: int) -> int:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
    emulator.emu_start(address, stop, count=256)
    expect(emulator.reg_read(UC_ARM64_REG_PC) == stop)
    return emulator.reg_read(UC_ARM64_REG_X0)


@pytest.mark.integration
def test_elf_arm64_pattern_substitution_rewrites_zero_move_and_preserves_results(tmp_path: Path) -> None:
    binary_path = _build_arm64_elf(tmp_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        symbol = next(item for item in binary.r2.cmdj("isj") if item.get("name") == "transform")
        address, size = int(symbol["vaddr"]), int(symbol["size"])
        original = binary.read_bytes(address, size)
        before = [_run_arm64_function(original, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206}).apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

    expect(result["mutations_applied"] == 1 and mutated != original, f"result={result}")
    expect(after == before == [0, 1, 0x123456789ABCDEF0], f"before={before}, after={after}")
    expect(original[:4] != mutated[:4] and original[4:] == mutated[4:], "rewrite must stay inside one instruction")
