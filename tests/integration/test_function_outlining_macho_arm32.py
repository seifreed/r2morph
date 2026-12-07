"""Bounded emulated FunctionOutlining evidence for Mach-O A32 objects."""

from __future__ import annotations

import hashlib
import shutil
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
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_macho_arm32.o"
_FIXTURE_SHA256 = "9e0d1b474db9da795f93b3124cfde32cf4facafa023728970b53e4f32d61397c"
_FUNCTION_ADDRESS = 0
_FUNCTION_SIZE = 12
_CAVE_ADDRESS = 12
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_STACK_SIZE = 0x1000
_RETURN_ADDRESS = _CODE_BASE + 0xFFC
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
)


def _prepare(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if str(section.get("name", "")).endswith("__text"))
    binary.r2.cmd(f"af @ 0x{_FUNCTION_ADDRESS:x}")
    binary._functions_cache = None
    function = next(function for function in binary.get_functions() if function.get("addr") == _FUNCTION_ADDRESS)
    return text, function


def _run(code: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN
    )
    emulator.mem_map(_CODE_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_ADDRESS)
    emulator.emu_start(_CODE_BASE + _FUNCTION_ADDRESS, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR),
        emulator.reg_read(UC_ARM_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_macho_arm32_function_outlining_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    inputs = (0, 1, 0x12345678, 0xFFFFFFFF)
    flags = range(16)

    with Binary(target, writable=True) as binary:
        text, function = _prepare(binary)
        text_start = int(text["vaddr"])
        text_size = int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        before = [_run(original_text, value, nzcv) for value in inputs for nzcv in flags]
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_run(updated_text, value, nzcv) for value in inputs for nzcv in flags]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    text_file_start = int(text["paddr"])
    allowed = set(range(text_file_start, text_file_start + _FUNCTION_SIZE)) | set(
        range(text_file_start + _CAVE_ADDRESS, text_file_start + _CAVE_ADDRESS + _FUNCTION_SIZE)
    )
    expect(support.supports("Mach-O", "arm"), support)
    expect(function["size"] == _FUNCTION_SIZE)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == _FUNCTION_ADDRESS and records[0]["size"] == _FUNCTION_SIZE)
    expect(before == after, "Mach-O A32 function outlining changed architectural state")
    expect([state[0][0] for state in after[:: len(flags)]] == [value + 7 & 0xFFFFFFFF for value in inputs])
    expect(bool(changed) and changed <= allowed, changed)
    expect(len(original_file) == len(after_file), "Mach-O object layout changed")


@pytest.mark.integration
def test_macho_arm32_function_outlining_rejects_referenced_cave_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        cmdj = binary.r2.cmdj

        def cmdj_with_cave_xref(command: str) -> Any:
            if command == f"axtj @ 0x{_CAVE_ADDRESS:x}":
                return [{"from": 0x100, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_cave_xref)
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "referenced Mach-O A32 cave was modified")
