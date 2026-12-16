"""Exact format/architecture support contract for pattern substitution."""

import json
from pathlib import Path

from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.pattern_types import Instruction
from scripts.validate_junit_evidence import _PROFILES
from tests.utils.assertions import expect


def test_pattern_substitution_support_matches_evidenced_cells() -> None:
    support = PatternSubstitutionPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(support.supports("ELF", "arm64"))
    expect(support.supports("PE", "arm64"))
    expect(support.supports("Mach-O", "arm64"))
    expect(not support.supports("PE", "AArch64"))
    expect(
        any("ADD RCX, 3 to LEA RCX, [RCX + 3] only when flags are dead" in note for note in support.notes),
        f"missing bounded ELF x86-64 ADD-to-LEA support note: {support.notes!r}",
    )


def test_elf_x86_64_mov_zero_to_xor_profile_has_exact_support_evidence() -> None:
    matrix_path = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    profile = next(item for item in matrix["passes"] if item["name"] == "pattern-substitution")
    source_cell = next(
        item for item in profile["evidence_cells"] if item["format"] == "ELF" and item["architecture"] == "x86-64"
    )
    expected = {
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_zero_to_xor.py::test_elf_x86_64_mov_zero_to_xor_preserves_native_result_and_exact_bytes",
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_zero_to_xor.py::test_elf_x86_64_mov_zero_to_xor_rejects_live_carry",
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_zero_to_xor.py::test_elf_x86_64_mov_zero_to_xor_probability_zero_is_full_image_noop",
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_zero_to_xor.py::test_elf_x86_64_mov_zero_to_xor_partial_write_rolls_back_full_image",
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_zero_to_xor.py::test_elf_x86_64_mov_zero_to_xor_validator_rejection_rolls_back_full_image",
    }

    expect(expected <= set(source_cell["evidence"]), "MOV-to-XOR source evidence is incomplete")


def test_elf_x86_64_mov_rax_rbx_to_lea_profile_has_exact_support_evidence() -> None:
    matrix_path = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    profile = next(item for item in matrix["passes"] if item["name"] == "pattern-substitution")
    source_cell = next(
        item for item in profile["evidence_cells"] if item["format"] == "ELF" and item["architecture"] == "x86-64"
    )
    test_file = "tests/integration/test_pattern_substitution_elf_x86_64_mov_reg_value_to_lea.py"
    required = {f"{test_file}::{case}" for case in _PROFILES["elf-x86-64-pattern-substitution-mov-reg-value-lea"][1]}

    expect(required <= set(source_cell["evidence"]), "MOV RAX,RBX-to-LEA evidence is incomplete")


def test_elf_x86_64_mov_ebx_zero_to_xor_profile_has_exact_support_evidence() -> None:
    matrix_path = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    profile = next(item for item in matrix["passes"] if item["name"] == "pattern-substitution")
    source_cell = next(
        item for item in profile["evidence_cells"] if item["format"] == "ELF" and item["architecture"] == "x86-64"
    )
    test_file = "tests/integration/test_pattern_substitution_elf_x86_64_mov_ebx_zero_to_xor.py"
    required = {f"{test_file}::{case}" for case in _PROFILES["elf-x86-64-pattern-substitution-ebx-zero-xor"][1]}

    expect(required <= set(source_cell["evidence"]), "MOV EBX-zero-to-XOR evidence is incomplete")


def test_shl_to_imul_profile_is_limited_to_size_preserving_immediates_and_rejects_live_flags() -> None:
    original = {"disasm": "shl rax, 2", "size": 4}
    replacement = PatternSubstitutionPass._shl_imul_replacement(original)

    expect(replacement is not None and replacement[0].opcode == "imul rax, rax, 4")
    expect(not PatternSubstitutionPass._preserves_flags(original, replacement or []))
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl eax, 1", "size": 2}) is None)
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl rax, 8", "size": 4}) is None)
    expect(PatternSubstitutionPass._shl_imul_replacement({"disasm": "shl [rax], 2", "size": 4}) is None)


def test_pattern_substitution_rejects_live_undefined_flag_changes() -> None:
    original = {"disasm": "xor eax, eax"}
    replacement = [Instruction(mnemonic="sub", operand_1="eax", operand_2="eax", opcode="sub eax, eax")]

    expect(not PatternSubstitutionPass._preserves_flags(original, replacement))


def test_pattern_substitution_does_not_consume_referenced_nop_padding() -> None:
    class ReferencedNopBinary:
        def read_bytes(self, _address: int, _size: int) -> bytes:
            return b"\x90"

        def get_xrefs_to(self, address: int) -> list[dict[str, int]]:
            return [{"from": 0x0FFC, "to": address}]

    instructions = [
        {"addr": 0x1000, "size": 2, "disasm": "inc eax"},
        {"addr": 0x1002, "size": 1, "disasm": "nop"},
    ]

    expect(PatternSubstitutionPass._extend_over_nop_padding(ReferencedNopBinary(), instructions, 0, 3) is None)


def test_pattern_substitution_accepts_exact_unreferenced_single_byte_nop_padding() -> None:
    class UnreferencedNopBinary:
        def read_bytes(self, _address: int, _size: int) -> bytes:
            return b"\x90"

        def get_xrefs_to(self, _address: int) -> list[dict[str, int]]:
            return []

    instructions = [
        {"addr": 0x1000, "size": 2, "disasm": "inc eax"},
        {"addr": 0x1002, "size": 1, "disasm": "nop"},
    ]

    span = PatternSubstitutionPass._extend_over_nop_padding(UnreferencedNopBinary(), instructions, 0, 3)

    expect(span == ({"addr": 0x1000, "size": 3, "disasm": "inc eax"}, [1]), span)


def test_pattern_substitution_ignores_radare2_fallthrough_xref_to_nop_padding() -> None:
    class FallthroughNopBinary:
        def read_bytes(self, _address: int, _size: int) -> bytes:
            return b"\x90"

        def get_xrefs_to(self, address: int) -> list[dict[str, int]]:
            return [{"from": 0x1000, "to": address}]

    instructions = [
        {"addr": 0x1000, "size": 2, "disasm": "inc eax"},
        {"addr": 0x1002, "size": 1, "disasm": "nop"},
    ]

    span = PatternSubstitutionPass._extend_over_nop_padding(FallthroughNopBinary(), instructions, 0, 3)

    expect(span == ({"addr": 0x1000, "size": 3, "disasm": "inc eax"}, [1]), span)


def test_pattern_substitution_requires_available_xref_data_for_nop_padding() -> None:
    class MissingXrefBinary:
        def read_bytes(self, _address: int, _size: int) -> bytes:
            return b"\x90"

    instructions = [
        {"addr": 0x1000, "size": 2, "disasm": "inc eax"},
        {"addr": 0x1002, "size": 1, "disasm": "nop"},
    ]

    expect(PatternSubstitutionPass._extend_over_nop_padding(MissingXrefBinary(), instructions, 0, 3) is None)
