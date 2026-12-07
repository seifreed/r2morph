"""Verify bounded PE ARMNT Thumb dead-code replacement on a pinned NOP fixture."""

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
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.s"
_FIXTURE_SHA256 = "fe02808988d15ee78987c2439cd482a3be2f4b88c02a9b48a3c19d445813f611"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_INSTRUCTIONS = 6
_FUNCTION_BYTES = 12
_INSTRUCTION_BYTES = 2
_ORIGINAL_NOP = bytes.fromhex("00bf")
_EXPECTED_SELF_MOVE = bytes.fromhex("3646")
_RETURN_SENTINEL = 0x500000
_FLAGS = tuple(nzcv << 28 for nzcv in range(16))


def _emulate_thumb(code: bytes, flags: int) -> tuple[int, ...]:
    base, stack, sentinel = 0x1000, 0x700000, _RETURN_SENTINEL
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(stack, 0x1000)
    emulator.mem_map(sentinel, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    for register, value in zip(
        (
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R6,
            UC_ARM_REG_SP,
            UC_ARM_REG_LR,
        ),
        (0xDEADBEEF, 0x12345678, 0x87654321, 0x11223344, 0x55667788, 0x99AABBCC, stack + 0x800, sentinel | 1),
        strict=True,
    ):
        emulator.reg_write(register, value)
    emulator.emu_start(base | 1, sentinel, count=32)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R6,
            UC_ARM_REG_SP,
            UC_ARM_REG_LR,
            UC_ARM_REG_CPSR,
            UC_ARM_REG_PC,
        )
    )


def _apply_preview(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": _INSTRUCTION_BYTES,
                "code_complexity": "medium",
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        instructions = binary.get_function_disasm(entry)
        original_code = binary.read_bytes(entry, text["size"])
        original_padding = binary.read_bytes(entry + _INSTRUCTION_BYTES, _INSTRUCTION_BYTES)

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    padding_file_offset = text["paddr"] + entry + _INSTRUCTION_BYTES - text["vaddr"]

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_padding = reopened.read_bytes(entry + _INSTRUCTION_BYTES, _INSTRUCTION_BYTES)
        rewritten_instructions = reopened.get_function_disasm(entry)
        mutated_code = reopened.read_bytes(entry, text["size"])

    original_states = tuple(_emulate_thumb(original_code, flags) for flags in _FLAGS)
    mutated_states = tuple(_emulate_thumb(mutated_code, flags) for flags in _FLAGS)

    checks = {
        "assembly source present": _FIXTURE_SOURCE.is_file(),
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT header": header_before["machine"] == _PE_ARMNT_MACHINE,
        "Thumb PE target": (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "one 12-byte Thumb function with one NOP": len(instructions) == _FUNCTION_INSTRUCTIONS
        and sum(instruction["size"] for instruction in instructions) == _FUNCTION_BYTES
        and instructions[1]["disasm"] == "nop"
        and instructions[1]["size"] == _INSTRUCTION_BYTES
        and instructions[-1]["disasm"] == "bx lr",
        "one distinct NOP replacement recorded": result["injection_points_found"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes == _ORIGINAL_NOP.hex()
        and records[0].mutated_bytes == _EXPECTED_SELF_MOVE.hex(),
        "replacement is a fixed-width Thumb self-MOV": original_padding == _ORIGINAL_NOP
        and rewritten_padding == _EXPECTED_SELF_MOVE
        and len(rewritten_padding) == _INSTRUCTION_BYTES
        and rewritten_instructions[1]["disasm"] == "mov r6, r6",
        "only the Thumb NOP bytes changed": changed_offsets
        == set(range(padding_file_offset, padding_file_offset + _INSTRUCTION_BYTES)),
        "Thumb execution state preserved and returned to sentinel for all NZCV states": original_states
        == mutated_states
        and all(state[-1] == _RETURN_SENTINEL for state in original_states),
        "image size and headers preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "PE remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"]) == ("arm", 16),
    }
    expect(all(checks.values()), checks)
