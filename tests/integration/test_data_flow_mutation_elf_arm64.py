"""Bounded ELF AArch64 evidence for data-flow register substitutions."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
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
    mov x9, x0
    add x0, x0, #7
    ret
.size transform, .-transform

.global branchy
.type branchy,%function
branchy:
    mov x9, x0
    cbz x0, .Lbranch_return
    add x0, x0, #1
.Lbranch_return:
    ret
.size branchy, .-branchy

.global memory_access
.type memory_access,%function
memory_access:
    mov x9, x0
    str x0, [sp, #-16]!
    ldr x0, [sp], #16
    ret
.size memory_access, .-memory_access
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "data_flow_arm64.s"
    object_file = tmp_path / "data_flow_arm64.o"
    binary_path = tmp_path / "data_flow_arm64.elf"
    source.write_text(_FUNCTIONS, encoding="ascii")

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


@pytest.mark.integration
def test_elf_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics(tmp_path: Path) -> None:
    binary_path = _build_arm64_elf(tmp_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        symbols = {
            item["name"]: (int(item["vaddr"]), int(item["size"]))
            for item in binary.r2.cmdj("isj")
            if item.get("name") in {"transform", "branchy", "memory_access"}
        }
        expect(set(symbols) == {"transform", "branchy", "memory_access"}, f"symbols={symbols}")
        address, size = symbols["transform"]
        original = binary.read_bytes(address, size)
        before = [_run_arm64_function(original, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
        rejected_code = {
            name: binary.read_bytes(function_address, function_size)
            for name, (function_address, function_size) in symbols.items()
            if name != "transform"
        }

        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206}).apply(
            binary
        )
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
        rejected_after = {
            name: binary.read_bytes(function_address, function_size)
            for name, (function_address, function_size) in symbols.items()
            if name != "transform"
        }

    expect(result["mutations_applied"] > 0 and mutated != original, f"result={result}")
    expect(after == before == [7, 8, 0x123456789ABCDEF7], f"before={before}, after={after}")
    expect(rejected_after == rejected_code, "branching or memory-access functions must remain unchanged")


def test_arm64_elf_and_pe_targets_are_supported_but_other_formats_are_rejected() -> None:
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "ELF64") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE32+") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE64") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "RAW") == "unsupported format")
    expect(DataFlowMutationPass._has_unsupported_arm64_instruction({"disasm": "str x0, [sp]"}))
    expect(DataFlowMutationPass._has_unsupported_arm64_instruction({"disasm": "cbz x0, 0x1000"}))
