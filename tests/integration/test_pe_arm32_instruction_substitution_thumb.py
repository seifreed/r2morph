"""Verify bounded PE ARMNT Thumb instruction-substitution behavior."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.exe"
_FIXTURE_SHA256 = "fe02808988d15ee78987c2439cd482a3be2f4b88c02a9b48a3c19d445813f611"
_PE_ARMNT_MACHINE = 0x1C4
_NOP = bytes.fromhex("00bf")
_MOV_R8 = bytes.fromhex("c046")
_INSTRUCTION_BYTES = 2


def _apply_substitution(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_replaces_only_thumb_nop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        nop_address = entry + 2
        instructions = binary.get_function_disasm(entry)
        original_nop = binary.read_bytes(nop_address, _INSTRUCTION_BYTES)

    result, records = _apply_substitution(target)
    mutated = target.read_bytes()
    file_offset = text["paddr"] + nop_address - text["vaddr"]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_nop = reopened.read_bytes(nop_address, _INSTRUCTION_BYTES)
        rewritten_instructions = reopened.get_function_disasm(entry)

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT Thumb target": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "function and return path preserved": [instruction["disasm"] for instruction in instructions]
        == ["movs r0, 0x2a", "nop", "mov r4, r4", "mov r5, r5", "mov r6, r6", "bx lr"]
        and rewritten_instructions[0]["disasm"] == "movs r0, 0x2a"
        and rewritten_instructions[-1]["disasm"] == "bx lr",
        "one distinct fixed-width NOP substitution": result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_disasm == "nop"
        and records[0].mutated_disasm == "mov r8, r8"
        and original_nop == _NOP
        and rewritten_nop == _MOV_R8
        and records[0].original_bytes == _NOP.hex()
        and records[0].mutated_bytes == _MOV_R8.hex(),
        "only the Thumb NOP encoding changed": changed_offsets == {file_offset, file_offset + 1},
        "PE headers and size preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "mutated image remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"])
        == ("arm", 16),
    }
    expect(all(checks.values()), checks)
