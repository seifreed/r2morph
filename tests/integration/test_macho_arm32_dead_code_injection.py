"""Bounded structural and emulated evidence for ARM32 dead-code replacement."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
)

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_dead_code_injection.o"
_FIXTURE_SHA256 = "387e460b666072bfadafc616523d8b7cfa4225270625ce805b46b56154797b40"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_FUNCTION_SIZE = 28
_FUNCTION_INSTRUCTION_COUNT = 7
_EXECUTED_INSTRUCTION_COUNT = 6  # Stop before bx lr; this is not a native return test.
_NOP_OFFSET = 4
_INITIAL_CPSR = 0xA0000010
_EXPECTED_R0 = 42
_EXPECTED_R1 = 3
_EXPECTED_R2 = 0
_EXPECTED_R3 = 0
_EXPECTED_R4 = 0
_EXPECTED_R5 = 0
_EXPECTED_R6 = 0
_ORIGINAL_NOP = bytes.fromhex("00f020e3")
_REPLACEMENT_SELF_MOV = bytes.fromhex("0550a0e1")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_function_body(code: bytes) -> tuple[int, int, int, int, int, int, int, int]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_ARM_REG_CPSR, _INITIAL_CPSR)
    emulator.emu_start(base, base + 0x800, count=_EXECUTED_INSTRUCTION_COUNT)
    return (
        emulator.reg_read(UC_ARM_REG_R0),
        emulator.reg_read(UC_ARM_REG_R1),
        emulator.reg_read(UC_ARM_REG_R2),
        emulator.reg_read(UC_ARM_REG_R3),
        emulator.reg_read(UC_ARM_REG_R4),
        emulator.reg_read(UC_ARM_REG_R5),
        emulator.reg_read(UC_ARM_REG_R6),
        emulator.reg_read(UC_ARM_REG_CPSR),
    )


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_replaces_one_nop_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 4,
                "code_complexity": "medium",
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _NOP_OFFSET
    expected_offsets = set(range(instruction_file_offset, instruction_file_offset + len(_ORIGINAL_NOP)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _NOP_OFFSET, 4)
        reopened_disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address}")
        replacement_disasm = reopened_disassembly[1]["disasm"]

    original_body_state = _emulate_function_body(original[text_start : text_start + text["size"]])
    mutated_body_state = _emulate_function_body(mutated[text_start : text_start + text["size"]])
    checks = {
        "pinned ARMv7 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one exact-size dead-code replacement": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["injection_points_found"] == 1
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["start_address"] == text_address + _NOP_OFFSET
        and records[0]["original_bytes"] == _ORIGINAL_NOP.hex()
        and records[0]["mutated_bytes"] == _REPLACEMENT_SELF_MOV.hex()
        and records[0]["metadata"]["injection_point_type"] == "padding"
        and records[0]["metadata"]["available_size"] == len(_ORIGINAL_NOP),
        "exact four-byte NOP replacement": original[
            instruction_file_offset : instruction_file_offset + len(_ORIGINAL_NOP)
        ]
        == _ORIGINAL_NOP
        and mutated_instruction == _REPLACEMENT_SELF_MOV
        and replacement_disasm == "mov r5, r5",
        "only the candidate NOP changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn body observables preserved": original_body_state
        == mutated_body_state
        == (
            _EXPECTED_R0,
            _EXPECTED_R1,
            _EXPECTED_R2,
            _EXPECTED_R3,
            _EXPECTED_R4,
            _EXPECTED_R5,
            _EXPECTED_R6,
            _INITIAL_CPSR,
        ),
    }
    expect(all(checks.values()), checks)
