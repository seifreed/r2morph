from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_FUNCTION_SOURCE = """.text
.global _start
.type _start,%function
_start:
    mov x0, #1
    bl transform
    b .
.size _start, .-_start
.global transform
.type transform,%function
transform:
    cmp x0, #0
    b.eq .Lzero
    add x0, x0, #1
    b .Lend
.Lzero:
    sub x0, x0, #1
.Lend:
    .rept 8
    nop
    .endr
    ret
.size transform, .-transform
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "cff_arm64.s"
    object_file = tmp_path / "cff_arm64.o"
    binary_path = tmp_path / "cff_arm64.elf"
    source.write_text(_FUNCTION_SOURCE, encoding="ascii")

    cross_compiler = shutil.which("aarch64-linux-gnu-gcc")
    if cross_compiler:
        run_command(
            [cross_compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
            check=True,
            text=True,
        )
        return binary_path

    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires a cross compiler or clang and ld.lld")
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


def test_arm64_cff_nop_sled_preserves_function_semantics(tmp_path: Path) -> None:
    binary_path = _build_arm64_elf(tmp_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        symbol = next(item for item in binary.r2.cmdj("isj") if item.get("name") == "transform")
        address, size = int(symbol["vaddr"]), int(symbol["size"])
        original = binary.read_bytes(address, size)
        before = [_run_arm64_function(original, address, value) for value in (0, 1)]

        result = ControlFlowFlatteningPass(
            {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1}
        ).apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, address, value) for value in (0, 1)]

    expect(result["jump_obfuscations"] > 0 and mutated != original)
    expect(after == before == [0xFFFFFFFFFFFFFFFF, 2])
