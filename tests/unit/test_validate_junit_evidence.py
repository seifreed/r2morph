from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from scripts.validate_junit_evidence import _PROFILES, validate
from tests.utils.assertions import expect


def _report(tmp_path, body: str):
    report = tmp_path / "results.xml"
    report.write_text(body, encoding="utf-8")
    return report


def test_validate_accepts_exact_successful_case_set(tmp_path, capsys) -> None:
    report = _report(
        tmp_path,
        '<testsuite><testcase name="case_a"/><testcase name="case_b"/></testsuite>',
    )

    validate(report, {"case_a", "case_b"}, "fixture")

    expect(capsys.readouterr().out == "Validated 2 fixture cases\n")


@pytest.mark.parametrize(
    "body",
    [
        '<testsuite><testcase name="case_a"/></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_a"/></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_b"><failure/></testcase></testsuite>',
        '<testsuite><testcase name="case_a"/><testcase name="case_b"><skipped/></testcase></testsuite>',
    ],
)
def test_validate_rejects_incomplete_or_unsuccessful_cases(tmp_path, body: str) -> None:
    with pytest.raises(ValueError, match="evidence is incomplete"):
        validate(_report(tmp_path, body), {"case_a", "case_b"}, "fixture")


def test_validate_reports_missing_xml(tmp_path) -> None:
    with pytest.raises(ValueError, match="report is missing"):
        validate(tmp_path / "missing.xml", {"case_a"}, "fixture")


def test_validate_reports_malformed_xml(tmp_path) -> None:
    with pytest.raises(ET.ParseError):
        validate(_report(tmp_path, "<testsuite>"), {"case_a"}, "fixture")


def test_macho_arm32_instruction_expansion_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm32-instruction-expansion"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm32.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 Mach-O ARM32 InstructionExpansion object cases\n")


def test_macho_x86_64_code_mobility_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-x86-64-code-mobility"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-x86-64-code-mobility.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 Mach-O x86-64 CodeMobility cases\n")


def test_elf_arm32_constant_unfolding_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-arm32-constant-unfolding"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-arm32-constant-unfolding.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 ELF ARM32 A32 ConstantUnfolding cases\n")


def test_elf_arm32_a32_opaque_predicate_profile_requires_all_eight_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-arm32-a32-opaque-predicates"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-arm32-a32-opaque-predicates.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 8 ELF ARM32 A32 OpaquePredicates cases\n")


def test_elf_x86_32_instruction_substitution_or_and_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-32-instruction-substitution-or-and"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-32-or-and.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 138 ELF x86-32 InstructionSubstitution OR-to-AND cases\n")


def test_elf_x86_64_instruction_substitution_self_move_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-instruction-substitution-self-move"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-self-move.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 105 ELF x86-64 InstructionSubstitution GPR self-move cases\n")


def test_elf_x86_64_instruction_substitution_test_self_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-instruction-substitution-test-self"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-test-self.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 285 ELF x86-64 InstructionSubstitution TEST-to-OR self cases\n")


def test_elf_x86_32_instruction_substitution_self_move_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-32-instruction-substitution-self-move"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-32-self-move.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 114 ELF x86-32 InstructionSubstitution GPR self-move cases\n")


def test_elf_x86_64_instruction_substitution_add_inc_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-instruction-substitution-immediate-one"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-immediate-one.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 240 ELF x86-64 InstructionSubstitution ADD/SUB immediate-one cases\n")


def test_elf_x86_64_instruction_substitution_xor_sub_zero_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-instruction-substitution-xor-sub-zero"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-xor-sub-zero.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 105 ELF x86-64 InstructionSubstitution XOR/SUB zero cases\n")


def test_elf_x86_64_instruction_substitution_mov_zero_profile_requires_all_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-instruction-substitution-mov-zero"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-mov-zero.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 240 ELF x86-64 InstructionSubstitution MOV-zero to XOR/SUB cases\n")


def test_elf_aarch64_control_flow_flattening_profile_requires_all_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-aarch64-control-flow-flattening"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-aarch64-control-flow-flattening.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 5 ELF AArch64 ControlFlowFlattening cases\n")


def test_elf_aarch64_code_mobility_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-aarch64-code-mobility"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-aarch64-code-mobility.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 ELF AArch64 CodeMobility cases\n")


def test_elf_aarch64_pattern_substitution_profile_requires_all_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-aarch64-pattern-substitution"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-aarch64-pattern-substitution.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 5 ELF AArch64 PatternSubstitution cases\n")


def test_elf_aarch64_stack_strings_profile_requires_all_eight_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-aarch64-stack-strings"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-aarch64-stack-strings.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 8 ELF AArch64 StackStrings cases\n")


def test_elf_x86_32_stack_strings_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-32-stack-strings"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-32-stack-strings.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 ELF x86-32 StackStrings cases\n")


def test_macho_arm64_short_jump_patching_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm64-short-jump-patching"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm64-short-jump-patching.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 Mach-O ARM64 ShortJumpPatching cases\n")


def test_macho_arm64_control_flow_flattening_profile_requires_all_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm64-control-flow-flattening"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm64-control-flow-flattening.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 5 Mach-O ARM64 ControlFlowFlattening cases\n")


def test_macho_arm64_pattern_substitution_profile_requires_all_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm64-pattern-substitution"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm64-pattern-substitution.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 5 Mach-O ARM64 PatternSubstitution cases\n")


def test_elf_x86_64_pattern_substitution_profile_requires_exact_native_and_rollback_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-x86-64-pattern-substitution-native"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-x86-64-pattern-substitution-native.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 181 ELF x86-64 PatternSubstitution cases\n")


@pytest.mark.parametrize(
    ("profile", "expected_label", "case_count"),
    [
        ("pe-x86-api-hashing-forwarded-export", "PE x86 APIHashing forwarded-export fallback", 4),
        ("pe-x86-api-hashing-custom-direct-export", "PE x86 APIHashing custom DLL direct export", 14),
        ("elf-arm32-a32-mov-zero-eor-expansion", "ELF ARM32 A32 MOV-zero to EOR InstructionExpansion", 4),
        ("elf-arm32-a32-mov-zero-sub-expansion", "ELF ARM32 A32 MOV-zero to SUB InstructionExpansion", 4),
        (
            "elf-arm32-a32-add-sub-nzcv-liveness",
            "ELF ARM32 A32 ADD/SUB NZCV liveness InstructionExpansion",
            4,
        ),
        ("elf-x86-64-instruction-expansion", "ELF x86-64 InstructionExpansion", 44),
        (
            "elf-x86-64-instruction-substitution-nop-equivalence",
            "ELF x86-64 InstructionSubstitution NOP-group self-exchange",
            7,
        ),
        ("elf-x86-64-pattern-substitution-mov-reg-value-lea", "ELF x86-64 PatternSubstitution MOV-to-LEA", 23),
        ("elf-x86-64-pattern-substitution-ebx-zero-xor", "ELF x86-64 PatternSubstitution EBX-zero to XOR", 28),
    ],
)
def test_new_exact_profiles_require_all_cases(
    tmp_path, capsys, profile: str, expected_label: str, case_count: int
) -> None:
    label, required_cases = _PROFILES[profile]
    expect(label == expected_label and len(required_cases) == case_count, (label, required_cases))
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / f"{profile}.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == f"Validated {case_count} {expected_label} cases\n")


def test_macho_arm64_opaque_predicates_profile_requires_all_six_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm64-opaque-predicates"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm64-opaque-predicates.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 6 Mach-O ARM64 OpaquePredicates cases\n")


def test_pe_armnt_thumb_api_hashing_profile_requires_all_seven_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["pe-armnt-thumb-api-hashing"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "pe-armnt-thumb-api-hashing.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 7 PE ARMNT Thumb APIHashing cases\n")


def test_macho_arm32_thumb_short_jump_patching_profile_requires_all_twelve_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm32-thumb-short-jump-patching"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm32-thumb-short-jump-patching.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 12 Mach-O ARM32 Thumb ShortJumpPatching cases\n")


def test_pe_arm64_import_obfuscation_profile_requires_all_ten_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["pe-arm64-import-obfuscation"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "pe-arm64-import-obfuscation.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 10 PE AArch64 ImportObfuscation cases\n")


def test_pe_armnt_thumb_import_obfuscation_profile_requires_all_ten_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["pe-armnt-thumb-import-obfuscation"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "pe-armnt-thumb-import-obfuscation.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 10 PE ARMNT Thumb ImportObfuscation cases\n")


def test_elf_arm32_polymorphic_engine_profile_requires_all_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-arm32-polymorphic-engine"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-arm32-polymorphic-engine.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 5 ELF ARM32 A32 PolymorphicEngine cases\n")


def test_elf_arm32_api_hashing_profile_requires_all_thirteen_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-arm32-api-hashing"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-arm32-api-hashing.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 13 ELF ARM32 A32 APIHashing cases\n")


def test_macho_arm32_api_hashing_profile_requires_all_thirteen_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm32-api-hashing"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm32-api-hashing.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 13 Mach-O ARM32 A32 APIHashing cases\n")


def test_macho_i386_api_hashing_profile_requires_all_nine_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-i386-api-hashing"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-i386-api-hashing.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 9 Mach-O i386 APIHashing cases\n")


def test_macho_self_modifying_code_profile_requires_all_85_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-self-modifying-code"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-self-modifying-code.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 85 Mach-O SelfModifyingCode cases\n")


def test_pe_arm64_self_modifying_code_profile_requires_all_ten_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["pe-arm64-self-modifying-code"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "pe-arm64-self-modifying-code.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 10 PE AArch64 SelfModifyingCode cases\n")


def test_pe_armnt_thumb_self_modifying_code_profile_requires_all_31_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["pe-armnt-thumb-self-modifying-code"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "pe-armnt-thumb-self-modifying-code.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 31 PE ARMNT Thumb SelfModifyingCode cases\n")


@pytest.mark.parametrize(
    ("profile", "case_count", "report_name"),
    [
        ("macho-arm64-code-mobility", 7, "macho-arm64-code-mobility.xml"),
        ("macho-arm32-code-mobility", 8, "macho-arm32-code-mobility.xml"),
        ("macho-arm32-constant-unfolding", 7, "macho-arm32-constant-unfolding.xml"),
        ("macho-x86-64-constant-unfolding", 9, "macho-x86-64-constant-unfolding.xml"),
        ("macho-arm32-function-outlining", 9, "macho-arm32-function-outlining.xml"),
        ("macho-arm64-function-outlining", 8, "macho-arm64-function-outlining.xml"),
        ("macho-i386-function-outlining", 5, "macho-i386-function-outlining.xml"),
        ("macho-i386-stack-strings", 6, "macho-i386-stack-strings.xml"),
        ("macho-x86-64-stack-strings", 6, "macho-x86-64-stack-strings.xml"),
        ("pe-x86-64-code-virtualization", 9, "pe-x86-64-code-virtualization.xml"),
        ("macho-i386-code-virtualization", 8, "macho-i386-code-virtualization.xml"),
        ("macho-i386-import-obfuscation", 13, "macho-i386-import-obfuscation.xml"),
        ("macho-arm32-import-obfuscation", 15, "macho-arm32-import-obfuscation.xml"),
        ("elf-aarch64-polymorphic-engine", 4, "elf-aarch64-polymorphic-engine.xml"),
        ("elf-x86-32-polymorphic-engine", 4, "elf-x86-32-polymorphic-engine.xml"),
        ("pe-arm64-polymorphic-engine", 5, "pe-arm64-polymorphic-engine.xml"),
        ("pe-armnt-thumb-polymorphic-engine", 5, "pe-armnt-thumb-polymorphic-engine.xml"),
        ("macho-arm64-polymorphic-engine", 5, "macho-arm64-polymorphic-engine.xml"),
        ("macho-arm32-polymorphic-engine", 5, "macho-arm32-polymorphic-engine.xml"),
        ("macho-i386-polymorphic-engine", 4, "macho-i386-polymorphic-engine.xml"),
        ("macho-x86-64-polymorphic-engine", 4, "macho-x86-64-polymorphic-engine.xml"),
        ("pe-armnt-thumb-self-modifying-code", 31, "pe-armnt-thumb-self-modifying-code.xml"),
    ],
)
def test_new_macho_profiles_require_all_exact_cases(
    tmp_path, capsys, profile: str, case_count: int, report_name: str
) -> None:
    label, required_cases = _PROFILES[profile]
    expect(len(required_cases) == case_count)
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / report_name
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == f"Validated {case_count} {label} cases\n")


def test_macho_arm32_a32_mutation_profile_requires_all_forty_five_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["macho-arm32-a32-mutations"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "macho-arm32-a32-mutations.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(
        capsys.readouterr().out
        == "Validated 45 Mach-O ARM32 A32 OpaquePredicates, ControlFlowFlattening, DataFlowMutation, "
        "AntiDisassembly, PatternSubstitution, and StackStrings cases\n"
    )


def test_elf_arm64_instruction_expansion_lsl_add_profile_requires_all_four_cases(tmp_path, capsys) -> None:
    label, required_cases = _PROFILES["elf-arm64-instruction-expansion-lsl-add"]
    suite = ET.Element("testsuite")
    for name in sorted(required_cases):
        ET.SubElement(suite, "testcase", name=name)
    report_path = tmp_path / "elf-arm64-lsl-add.xml"
    ET.ElementTree(suite).write(report_path, encoding="unicode")

    validate(report_path, required_cases, label)

    expect(capsys.readouterr().out == "Validated 4 ELF AArch64 InstructionExpansion LSL-to-ADD cases\n")
