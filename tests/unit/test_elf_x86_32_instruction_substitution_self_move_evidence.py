from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from scripts.validate_junit_evidence import _PROFILES, validate
from tests.utils.assertions import expect


def test_elf_x86_32_gpr_self_move_profile_requires_exact_native_and_rollback_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-32-instruction-substitution-self-move"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report = tmp_path / "elf-x86-32-self-move.xml"
    ET.ElementTree(suite).write(report, encoding="unicode")

    validate(report, required_cases, label)

    expect(capsys.readouterr().out == "Validated 114 ELF x86-32 InstructionSubstitution GPR self-move cases\n")


@pytest.mark.parametrize(
    "missing_case",
    [
        "test_elf_x86_32_self_move_to_xchg_preserves_native_state_and_exact_bytes[edi-4294967295-2194]",
        "test_elf_x86_32_self_move_probability_zero_is_full_image_noop[eax]",
        "test_elf_x86_32_self_move_partial_write_restores_full_image[ebx]",
        "test_elf_x86_32_self_move_validator_rejection_restores_full_image[edi]",
    ],
)
def test_elf_x86_32_gpr_self_move_profile_rejects_missing_native_or_rollback_case(tmp_path, missing_case: str) -> None:
    label, required_cases = _PROFILES["elf-x86-32-instruction-substitution-self-move"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases - {missing_case}):
        ET.SubElement(suite, "testcase", name=name)
    report = tmp_path / "elf-x86-32-self-move-incomplete.xml"
    ET.ElementTree(suite).write(report, encoding="unicode")

    with pytest.raises(ValueError, match="evidence is incomplete"):
        validate(report, required_cases, label)
