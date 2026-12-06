"""Bounded structural and emulated evidence for Mach-O i386 constant unfolding."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_constant_unfolding.o"
_FIXTURE_SHA256 = "c954a48666bf2fc9e5a7cccd26c43201e2944fc1944f073ce373f2462dc945da"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_FUNCTION_SIZE = 17
_UNFOLDED_INSTRUCTION_OFFSET = 3
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_EBP = 0x12345678
_INITIAL_ESP_OFFSET = 0x800
_RETURN_VALUE = 42
_EXPECTED_SIZE_DELTA = -3
_ORIGINAL_INSTRUCTION = bytes.fromhex("b900000000")
_UNFOLDED_INSTRUCTION = bytes.fromhex("29c9909090")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function_body(code: bytes) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_EBP, _INITIAL_EBP)
    emulator.reg_write(UC_X86_REG_EBX, 0xBBBBBBBB)
    emulator.reg_write(UC_X86_REG_ECX, 0xCCCCCCCC)
    emulator.reg_write(UC_X86_REG_EDI, 0xDDDDDDDD)
    emulator.reg_write(UC_X86_REG_ESI, 0xEEEEEEEE)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE, return_address, count=32)
    # EFLAGS is caller-clobbered by the i386 ABI; compare function outputs and preserved registers.
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_EBX,
            UC_X86_REG_ECX,
            UC_X86_REG_EDI,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
        )
    )


@pytest.mark.integration
def test_macho_x86_constant_unfolding_mutates_one_object_instruction(tmp_path: Path) -> None:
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
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 2,
                "max_sequence_length": 10,
                "size_limit": 3.0,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _UNFOLDED_INSTRUCTION_OFFSET
    expected_offsets = set(range(instruction_file_offset, instruction_file_offset + len(_ORIGINAL_INSTRUCTION)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _UNFOLDED_INSTRUCTION_OFFSET, 5)
        reopened_disassembly = reopened.r2.cmdj(f"pdj 8 @ {text_address}")

    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one zero-constant unfold": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["constants_unfolded"] == 1
        and result["size_increase"] == _EXPECTED_SIZE_DELTA
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "mov ecx, 0"
        and records[0]["mutated_disasm"] == "sub ecx, ecx"
        and records[0]["original_bytes"] == _ORIGINAL_INSTRUCTION.hex()
        and records[0]["mutated_bytes"] == _UNFOLDED_INSTRUCTION.hex(),
        "exact instruction and NOP-fill bytes": original[
            instruction_file_offset : instruction_file_offset + len(_ORIGINAL_INSTRUCTION)
        ]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _UNFOLDED_INSTRUCTION
        and reopened_disassembly[2]["disasm"] == "sub ecx, ecx",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn function observables preserved": _execute_function_body(
            original[text_start : text_start + text["size"]]
        )
        == _execute_function_body(mutated[text_start : text_start + text["size"]])
        == (
            _RETURN_VALUE,
            _INITIAL_EBP,
            0xBBBBBBBB,
            0,
            0xDDDDDDDD,
            0xEEEEEEEE,
            _STACK_BASE + _INITIAL_ESP_OFFSET,
        ),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "instruction_bytes": mutated_instruction.hex(),
            "disassembly": reopened_disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_offsets": sorted(expected_offsets),
        },
    )
