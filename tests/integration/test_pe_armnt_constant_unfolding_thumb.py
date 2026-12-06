"""Bounded structural and emulated evidence for Thumb register zeroing."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R1

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.constant_unfolding_helpers import unfold_zero
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_constant_unfolding_thumb.exe"
_FIXTURE_SHA256 = "bbb6c3929626e01ab3a035af3a791f5bdf63de36d8d21a09ded7ceeb4d2fd375"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_SIZE = 20
_EXECUTED_INSTRUCTION_COUNT = 8  # Stop before nop and bx lr; this is not a native return test.
_INSTRUCTION_OFFSET = 0
_ORIGINAL_INSTRUCTION = bytes.fromhex("0021")
_REWRITTEN_INSTRUCTION = bytes.fromhex("4940")
_INITIAL_FLAG_SETS = (0x00000000, 0x10000000, 0x20000000, 0x30000000)


@pytest.mark.parametrize(
    "arch_info",
    (
        {"arch": "arm", "format": "ELF"},
        {"arch": "arm", "format": "MACH0"},
        {"arch": "x86", "format": "PE32"},
    ),
)
def test_thumb_zero_unfold_keeps_other_architecture_forms(arch_info: dict[str, Any]) -> None:
    class _OtherArchitecture:
        def get_arch_info(self) -> dict[str, Any]:
            return arch_info

    result = unfold_zero("r1", 16, _OtherArchitecture(), 0)
    expect(result in (["xor r1, r1"], ["sub r1, r1"], ["and r1, 0"]))


def test_thumb_zero_unfold_does_not_target_high_registers() -> None:
    class _PEThumb:
        def get_arch_info(self) -> dict[str, Any]:
            return {"arch": "arm", "format": "PE32"}

    expect(unfold_zero("r8", 16, _PEThumb(), 0) != ["eors r8, r8"])


def _emulate_function_body(code: bytes, initial_flags: int) -> tuple[int, int]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_ARM_REG_CPSR, initial_flags | 0x30)
    emulator.emu_start(base | 1, base + len(code), count=_EXECUTED_INSTRUCTION_COUNT)
    return emulator.reg_read(UC_ARM_REG_R1), emulator.reg_read(UC_ARM_REG_CPSR)


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_preserves_thumb_register_and_flags(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        functions = binary.get_functions()
        function = next(function for function in functions if int(function["addr"]) == entry)
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 1,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        binary.save()

    mutated = target.read_bytes()
    instruction_file_offset = int(text["paddr"]) + _INSTRUCTION_OFFSET
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _REWRITTEN_INSTRUCTION, strict=True))
        if before != after
    }
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_instruction = reopened.read_bytes(entry + _INSTRUCTION_OFFSET, len(_REWRITTEN_INSTRUCTION))
        reopened_function = next(function for function in reopened.get_functions() if int(function["addr"]) == entry)
        persisted_code = reopened.read_bytes(entry, _FUNCTION_SIZE)

    original_states = tuple(_emulate_function_body(original_code, flags) for flags in _INITIAL_FLAG_SETS)
    mutated_states = tuple(_emulate_function_body(mutated_code, flags) for flags in _INITIAL_FLAG_SETS)
    checks = {
        "pinned ARMNT Thumb fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT Thumb target": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32")
        and (reopened_architecture["arch"], reopened_architecture["bits"], reopened_architecture["format"])
        == ("arm", 16, "PE32"),
        "minimum-size entry function": function["size"] == reopened_function["size"] == _FUNCTION_SIZE,
        "one same-width zero unfold": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["constants_unfolded"] == 1
        and result["size_increase"] == 0
        and len(records) == 1
        and records[0]["original_disasm"] == "movs r1, 0"
        and records[0]["mutated_disasm"] == "eors r1, r1",
        "exact two-byte encodings persisted": original_code[_INSTRUCTION_OFFSET : _INSTRUCTION_OFFSET + 2]
        == _ORIGINAL_INSTRUCTION
        and persisted_instruction == _REWRITTEN_INSTRUCTION,
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "PE header and file size preserved": read_pe_header(target) == header_before and len(mutated) == len(original),
        "Unicorn R1 and CPSR preserved": original_states == mutated_states
        and all(state[0] == 0 for state in original_states)
        and all(
            state[1] & 0xF0000030 == 0x40000030 | initial_flags & 0x30000000
            for state, initial_flags in zip(original_states, _INITIAL_FLAG_SETS, strict=True)
        )
        and persisted_code == mutated_code,
    }
    expect(
        all(checks.values()),
        checks | {"actual changed offsets": sorted(changed_offsets), "expected offsets": sorted(expected_offsets)},
    )
