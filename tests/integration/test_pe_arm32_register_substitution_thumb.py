"""Verify bounded PE ARMNT Thumb register-substitution preview behavior."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_register_substitution_thumb.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_register_substitution_thumb.s"
_FIXTURE_SHA256 = "989979f9ca9a09747a4d701549dcb8c13104c339961d911798dd5c03b1b935f4"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_BYTES = 10
_FUNCTION_INSTRUCTIONS = 5
_RETURN_VALUE = 42
_EXPECTED_MUTATIONS = 2
_EXPECTED_REWRITE_OFFSETS = {
    2: (bytes.fromhex("0121"), bytes.fromhex("0122")),
    4: (bytes.fromhex("491c"), bytes.fromhex("521c")),
}


def _apply_preview(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm32_register_substitution_renames_only_local_thumb_register(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        expected_rewrites = {entry + offset: values for offset, values in _EXPECTED_REWRITE_OFFSETS.items()}
        instructions = binary.get_function_disasm(entry)
        original_rewrites = {address: binary.read_bytes(address, 2) for address in expected_rewrites}

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_file_changes = {
        text["paddr"] + address - text["vaddr"] + offset
        for address, (before, after) in expected_rewrites.items()
        for offset, (before_byte, after_byte) in enumerate(zip(before, after, strict=True))
        if before_byte != after_byte
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_bytes = {address: reopened.read_bytes(address, 2) for address in expected_rewrites}
        rewritten_instructions = reopened.get_function_disasm(entry)

    checks = {
        "assembly source present": _FIXTURE_SOURCE.is_file(),
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT header": header_before.get("machine") == _PE_ARMNT_MACHINE,
        "Thumb PE target": (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "minimal function shape": len(instructions) == _FUNCTION_INSTRUCTIONS
        and sum(instruction["size"] for instruction in instructions) == _FUNCTION_BYTES
        and [instruction["disasm"] for instruction in instructions]
        == ["movs r0, 0x2a", "movs r1, 1", "adds r1, r1, 1", "mov r4, r4", "bx lr"],
        "one register renamed through both instructions": result["registers_substituted"] == 1
        and result["mutations_applied"] == _EXPECTED_MUTATIONS
        and [(record.original_disasm, record.mutated_disasm) for record in records]
        == [("movs r1, 1", "movs r2, 1"), ("adds r1, r1, 1", "adds r2, r2, 1")],
        "both rewrites retain 16-bit Thumb width": all(
            original_rewrites[address] == before and rewritten_bytes[address] == after
            for address, (before, after) in expected_rewrites.items()
        ),
        "only the renamed-register encoding bytes changed": changed_offsets == expected_file_changes,
        "return-value register and return instruction preserved": rewritten_instructions[0]["disasm"]
        == f"movs r0, 0x{_RETURN_VALUE:x}"
        and rewritten_instructions[-1]["disasm"] == "bx lr",
        "image size and headers preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "PE remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"]) == ("arm", 16),
    }
    expect(all(checks.values()), checks)
