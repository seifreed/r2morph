"""Emulated evidence for register substitution in Mach-O ARMv7 objects."""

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
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_nop_insertion.o"
_FIXTURE_SHA256 = "46edae1dea7de3c3dfe5c6dd72de1110fe8dff94e5db6cd441ae213c6a0993d0"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_ORIGINAL_INSTRUCTION = bytes.fromhex("0220a0e1")
_MUTATED_INSTRUCTION = bytes.fromhex("0110a0e1")
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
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


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_function(code: bytes, nzcv: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    stop = _CODE_BASE + 0x800
    emulator.reg_write(UC_ARM_REG_LR, stop)

    def stop_at_return(uc: Any, address: int, _size: int, _user_data: Any) -> None:
        if address == stop:
            uc.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, stop_at_return)
    emulator.emu_start(_CODE_BASE, _CODE_BASE + 0x1000, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_macho_arm32_register_substitution_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        text_before = original[text_start : text_start + text["size"]]
        semantic_before = {nzcv: _emulate_function(text_before, nzcv) for nzcv in range(16)}
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    semantic_after = {nzcv: _emulate_function(text_after, nzcv) for nzcv in range(16)}
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_offset = text_start + 4
    expected_offsets = {instruction_offset, instruction_offset + 1}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + 4, 4)

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["registers_substituted"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov r2, r2"
        and records[0]["mutated_disasm"] == "mov r1, r1"
        and records[0]["metadata"]["original_register"] == "r2"
        and records[0]["metadata"]["substitute_register"] == "r1",
        "same-width self-MOV encoding": original[instruction_offset : instruction_offset + 4] == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _MUTATED_INSTRUCTION,
        "only the selected instruction encoding changed": changed_offsets == expected_offsets,
        "Unicorn observables preserved across NZCV states": semantic_after == semantic_before,
        "Unicorn returned through LR sentinel for all NZCV states": all(
            state[-3] == _CODE_BASE + 0x800 and state[-1] == _CODE_BASE + 0x800 for state in semantic_before.values()
        ),
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
    }
    expect(all(checks.values()), checks)
