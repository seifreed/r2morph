"""Structural evidence for register substitution in Mach-O ARMv7 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_nop_insertion.o"
_FIXTURE_SHA256 = "46edae1dea7de3c3dfe5c6dd72de1110fe8dff94e5db6cd441ae213c6a0993d0"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_ORIGINAL_INSTRUCTION = bytes.fromhex("0220a0e1")
_MUTATED_INSTRUCTION = bytes.fromhex("0110a0e1")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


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
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
    }
    expect(all(checks.values()), checks)
