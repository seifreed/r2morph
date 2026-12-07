"""Bounded Unicorn evidence for the ELF32 ARM A32 CFF preview."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "control_flow_flattening_elf_arm32_a32.s"
_NOP_RUN_OFFSET = 8
_NOP_RUN = bytes.fromhex("00f020e300f020e300f020e3")
_BRANCH_OVER_DEAD_CODE = bytes.fromhex("010000ea01c08ce201c08ce2")
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_STOP_ADDRESS = _CODE_BASE + 0xFFC
_REGISTERS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _build_elf_arm32(tmp_path: Path, *, executable: bool = True) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF ARM32 A32 CFF evidence requires clang, ld.lld, and radare2")
    object_file = tmp_path / "cff_a32.o"
    binary = tmp_path / ("cff_a32" if executable else "cff_a32_object")
    run_command([clang, "--target=armv7-linux-gnueabihf", "-c", _SOURCE, "-o", object_file], check=True, text=True)
    if executable:
        run_command(
            [
                linker,
                "-m",
                "armelf_linux_eabi",
                "-z",
                "max-page-size=4096",
                "--image-base=0",
                "--entry=cff_a32_fixture",
                "-Ttext=0x2000",
                object_file,
                "-o",
                binary,
            ],
            check=True,
            text=True,
        )
    else:
        shutil.copyfile(object_file, binary)
    return binary


@contextmanager
def _open_binary(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd("af @ 0x2000")
        binary._functions_cache = None
        yield binary


def _emulate(code: bytes, entry_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_BASE + entry_offset, _STOP_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original_file = target.read_bytes()
    with _open_binary(target) as binary:
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size, text_file_start = int(text["vaddr"]), int(text["size"]), int(text["paddr"])
        code = binary.read_bytes(text_start, text_size)
        functions = binary.get_functions()
        function = next(function for function in functions if function.get("addr") == text_start)
        entry_offset = int(function["addr"]) - text_start
        before = {
            (value, nzcv): _emulate(code, entry_offset, value, nzcv)
            for value in (0, 1, 0x12345678, 0xFFFFFFFF)
            for nzcv in range(16)
        }
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        mutated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after = {
        (value, nzcv): _emulate(mutated_text, entry_offset, value, nzcv)
        for value in (0, 1, 0x12345678, 0xFFFFFFFF)
        for nzcv in range(16)
    }
    changed = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before_byte != after_byte
    }
    expect(architecture.get("format") == "ELF32" and architecture.get("arch") == "arm", architecture)
    expect(code[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _NOP_RUN)
    expect(mutated_text[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _BRANCH_OVER_DEAD_CODE, result)
    expect(result["mutations_applied"] == 1 and support.supports("ELF", "arm"), result)
    expect(before == after, "A32 CFF preview changed registers, flags, stack, or return state")
    expect(changed == set(range(text_file_start + _NOP_RUN_OFFSET, text_file_start + _NOP_RUN_OFFSET + len(_NOP_RUN))))
    expect(len(original_file) == len(target.read_bytes()), "ELF file size changed")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_rejects_relocatable_object(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path, executable=False)
    before = target.read_bytes()
    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == before, "unsupported ET_REL input was modified")
