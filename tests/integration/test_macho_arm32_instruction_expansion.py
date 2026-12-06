"""Structural and emulated evidence for ARM-mode Mach-O instruction expansion."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_instruction_expansion.o"
_FIXTURE_SHA256 = "59eb2ddf61c45cf392a0639964170f918844117f64bfe07e894c98a5c671e1ae"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_FUNCTION_SIZE = 32
_FUNCTION_INSTRUCTION_COUNT = 8
_EXECUTED_INSTRUCTION_COUNT = 7  # Stop before bx lr; this is not a native return test.
_EXPANDED_INSTRUCTION_OFFSET = 8
_INITIAL_CPSR = 0xA0000010
_EXPECTED_R0 = 42
_EXPECTED_R1 = 2
_EXPECTED_R2 = 0
_EXPECTED_R3 = 1
_ORIGINAL_INSTRUCTION = bytes.fromhex("8110a0e1")
_EXPANDED_INSTRUCTION = bytes.fromhex("011081e0")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_function_body(code: bytes) -> tuple[int, int, int, int, int]:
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
        emulator.reg_read(UC_ARM_REG_CPSR),
    )


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_mutates_one_object_instruction(tmp_path: Path) -> None:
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
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 1.0,
                "max_expansions_per_function": 1,
                "max_expansion_size": 4,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _EXPANDED_INSTRUCTION_OFFSET
    expected_offsets = {instruction_file_offset, instruction_file_offset + 2, instruction_file_offset + 3}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _EXPANDED_INSTRUCTION_OFFSET, 4)
        reopened_disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address}")
        expanded_disasm = reopened_disassembly[2]["disasm"]

    original_body_state = _emulate_function_body(original[text_start : text_start + text["size"]])
    mutated_body_state = _emulate_function_body(mutated[text_start : text_start + text["size"]])
    checks = {
        "pinned ARMv7 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "single exact-width expansion": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["total_expansions"] == 1
        and result["size_increase_bytes"] == 0
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "lsl r1, r1, 1"
        and records[0]["mutated_disasm"] == "add r1, r1, r1",
        "exact four-byte instruction encoding": original[instruction_file_offset : instruction_file_offset + 4]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _EXPANDED_INSTRUCTION
        and expanded_disasm == "add r1, r1, r1",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn body observables preserved": original_body_state
        == mutated_body_state
        == (_EXPECTED_R0, _EXPECTED_R1, _EXPECTED_R2, _EXPECTED_R3, _INITIAL_CPSR),
    }
    expect(all(checks.values()), checks)
