"""Contracts for exact native stability evidence gates in CI."""

from __future__ import annotations

from pathlib import Path

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOW = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
_NATIVE_ARM64_PE_GATE = (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(
    encoding="utf-8"
)


def _step(name: str, following_name: str) -> str:
    start = _WORKFLOW.index(f"      - name: {name}\n")
    end = _WORKFLOW.index(f"      - name: {following_name}\n", start)
    return _WORKFLOW[start:end]


def _assert_exact_junit_gate(section: str, report_name: str, cases: set[str]) -> None:
    expect(report_name in section and 'report.findall(".//failure")' in section)
    expect('report.findall(".//error")' in section and 'report.findall(".//skipped")' in section)
    expect("duplicates = sorted(name for name in required if names.count(name) != 1)" in section)
    expect("len(cases) != len(required) or missing or duplicates" in section)
    expect(all(f'"{case}"' in section for case in cases))


def test_elf_x86_32_constant_unfolding_native_gate_requires_all_transaction_cases() -> None:
    run = _step(
        "Run native ELF x86-32 ConstantUnfolding cases",
        "Require complete native ELF x86-32 ConstantUnfolding JUnit evidence",
    )
    require = _step(
        "Require complete native ELF x86-32 ConstantUnfolding JUnit evidence",
        "Upload native ELF x86-32 ConstantUnfolding evidence",
    )
    cases = {
        "test_elf_x86_32_constant_unfolding_preserves_multiple_native_inputs",
        "test_elf_x86_32_constant_unfolding_probability_zero_is_full_image_noop",
        "test_elf_x86_32_constant_unfolding_partial_write_restores_full_image",
        "test_elf_x86_32_constant_unfolding_validator_rejection_restores_full_image",
    }

    expect('R2MORPH_REQUIRE_NATIVE_ELF_X86_32: "1"' in run)
    expect("test_elf_x86_32_constant_unfolding_native_evidence.py" in run)
    _assert_exact_junit_gate(require, "elf-x86-32-constant-unfolding-native.xml", cases)


def test_elf_x86_32_pattern_substitution_native_gate_requires_all_transaction_cases() -> None:
    run = _step(
        "Run native ELF x86-32 PatternSubstitution cases",
        "Require complete native ELF x86-32 PatternSubstitution JUnit evidence",
    )
    require = _step(
        "Require complete native ELF x86-32 PatternSubstitution JUnit evidence",
        "Upload native ELF x86-32 PatternSubstitution evidence",
    )
    cases = {
        "test_elf_x86_32_pattern_substitution_preserves_execution",
        "test_elf_x86_32_pattern_substitution_probability_zero_is_full_image_noop",
        "test_elf_x86_32_pattern_substitution_partial_write_restores_full_image",
        "test_elf_x86_32_pattern_substitution_validation_rejection_rolls_back_full_image",
    }

    expect('R2MORPH_REQUIRE_NATIVE_ELF_X86_32: "1"' in run)
    _assert_exact_junit_gate(require, "elf-x86-32-pattern-substitution-native.xml", cases)


def test_elf_x86_32_data_flow_mutation_native_gate_requires_all_transaction_cases() -> None:
    run = _step(
        "Run native ELF x86-32 DataFlowMutation cases",
        "Require complete native ELF x86-32 DataFlowMutation JUnit evidence",
    )
    require = _step(
        "Require complete native ELF x86-32 DataFlowMutation JUnit evidence",
        "Upload native ELF x86-32 DataFlowMutation evidence",
    )
    cases = {
        "test_elf_x86_32_data_flow_mutation_preserves_execution",
        "test_elf_x86_32_data_flow_mutation_probability_zero_is_full_image_noop",
        "test_elf_x86_32_data_flow_mutation_partial_write_restores_full_image",
        "test_elf_x86_32_data_flow_mutation_validation_rejection_rolls_back_full_image",
    }

    expect('R2MORPH_REQUIRE_NATIVE_ELF_X86_32: "1"' in run)
    _assert_exact_junit_gate(require, "elf-x86-32-data-flow-mutation-native.xml", cases)


def test_elf_x86_32_control_flow_flattening_native_gate_requires_all_transaction_cases() -> None:
    run = _step(
        "Run native ELF x86-32 ControlFlowFlattening cases",
        "Require complete native ELF x86-32 ControlFlowFlattening JUnit evidence",
    )
    require = _step(
        "Require complete native ELF x86-32 ControlFlowFlattening JUnit evidence",
        "Upload native ELF x86-32 ControlFlowFlattening evidence",
    )
    cases = {
        "test_elf_x86_32_control_flow_flattening_preserves_exit_code",
        "test_elf_x86_32_control_flow_flattening_probability_zero_is_full_image_noop",
        "test_elf_x86_32_control_flow_flattening_partial_write_restores_full_image",
        "test_elf_x86_32_control_flow_flattening_validation_rejection_rolls_back_full_image",
    }

    expect('R2MORPH_REQUIRE_NATIVE_ELF_X86_32: "1"' in run)
    _assert_exact_junit_gate(require, "elf-x86-32-control-flow-flattening-native.xml", cases)


def test_macho_arm64_constant_unfolding_native_gate_is_architecture_scoped_and_exact() -> None:
    run = _step(
        "Run native Mach-O ARM64 ConstantUnfolding cases",
        "Require complete native Mach-O ARM64 ConstantUnfolding JUnit evidence",
    )
    require = _step(
        "Require complete native Mach-O ARM64 ConstantUnfolding JUnit evidence",
        "Upload native Mach-O ARM64 ConstantUnfolding evidence",
    )
    cases = {
        "test_macho_arm64_constant_unfolding_preserves_native_outputs_across_values",
        "test_macho_arm64_constant_unfolding_probability_zero_preserves_full_image",
        "test_macho_arm64_constant_unfolding_validator_rejection_restores_full_image",
        "test_macho_arm64_constant_unfolding_partial_write_restores_full_image",
    }

    expect("runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'" in run)
    expect("test_macho_arm64_constant_unfolding_native.py" in run)
    _assert_exact_junit_gate(require, "macho-arm64-constant-unfolding-native.xml", cases)


def test_macho_x86_64_anti_disassembly_native_gate_is_intel_scoped_and_exact() -> None:
    run = _step(
        "Run native x86-64 Mach-O AntiDisassembly cases",
        "Require complete native x86-64 Mach-O AntiDisassembly JUnit evidence",
    )
    require = _step(
        "Require complete native x86-64 Mach-O AntiDisassembly JUnit evidence",
        "Upload native x86-64 Mach-O AntiDisassembly evidence",
    )
    cases = {
        "test_macho_x86_64_anti_disassembly_preserves_native_observables",
        "test_macho_x86_64_anti_disassembly_probability_zero_is_full_image_noop",
        "test_macho_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image",
    }

    expect("matrix.os == 'macos-15-intel' && matrix.python-version == '3.12'" in run)
    expect('--junitxml="${RUNNER_TEMP}/macho-x86-64-anti-disassembly-native.xml"' in run)
    _assert_exact_junit_gate(require, "macho-x86-64-anti-disassembly-native.xml", cases)


def test_elf_aarch64_constant_unfolding_cases_are_required_by_native_linux_gate() -> None:
    run = _step(
        "Run native ELF ARM64 NOP and register-substitution cases",
        "Require complete native ELF ARM64 JUnit evidence",
    )
    require = _step("Require complete native ELF ARM64 JUnit evidence", "Upload native ELF ARM64 evidence")
    cases = {
        "test_elf_aarch64_constant_unfolding_preserves_native_outputs_across_values",
        "test_elf_aarch64_constant_unfolding_probability_zero_is_full_image_noop",
        "test_elf_aarch64_constant_unfolding_partial_write_restores_full_image",
        "test_elf_aarch64_constant_unfolding_validator_rejection_restores_full_image",
    }

    expect("ubuntu-24.04-arm" in _WORKFLOW)
    expect(all(case in run and f'"{case}"' in require for case in cases))


def test_pe_arm64_constant_unfolding_cases_are_required_by_native_windows_gate() -> None:
    run = _step("Run native ARM64 PE NOP smoke", "Require native ARM64 PE mutation cases")
    require = _step("Require native ARM64 PE mutation cases", "Upload native ARM64 PE NOP evidence")
    cases = {
        "test_pe_arm64_constant_unfolding_preserves_native_results_across_values",
        "test_pe_arm64_constant_unfolding_probability_zero_preserves_full_image",
        "test_pe_arm64_constant_unfolding_partial_write_restores_full_image",
        "test_pe_arm64_constant_unfolding_validator_rejection_restores_full_image",
    }

    expect("runs-on: windows-11-arm" in _WORKFLOW)
    expect("require_native_arm64_pe_cases.ps1" in require)
    expect(all(case in run and f'"{case}"' in _NATIVE_ARM64_PE_GATE for case in cases))
    expect("//failure|//error|//skipped" in _NATIVE_ARM64_PE_GATE)
    expect("$cases.Count -ne 61" in _NATIVE_ARM64_PE_GATE)
    expect(
        all(
            case in run and f'"{case}"' in _NATIVE_ARM64_PE_GATE
            for case in (
                "test_pe_arm64_instruction_expansion_probability_zero_is_full_image_noop",
                "test_pe_arm64_instruction_expansion_validation_rejection_restores_full_image",
                "test_pe_arm64_instruction_expansion_partial_write_restores_full_image",
                "test_pe_arm64_dead_code_injection_probability_zero_is_full_image_noop",
                "test_pe_arm64_dead_code_injection_validation_rejection_restores_full_image",
                "test_pe_arm64_dead_code_injection_partial_write_restores_full_image",
                "test_pe_arm64_block_reordering_preserves_full_observables",
                "test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation",
                "test_pe_arm64_block_reordering_preserves_native_process_result",
                "test_pe_arm64_block_reordering_probability_zero_is_full_image_noop",
                "test_pe_arm64_block_reordering_validation_rejection_restores_full_image",
                "test_pe_arm64_block_reordering_partial_write_restores_full_image",
                "test_pe_arm64_block_reordering_incomplete_successful_write_restores_full_image",
                "test_pe_arm64_block_reordering_unrecoverable_partial_write_raises",
            )
        )
    )
    expect(
        all(
            case in run and f'"{case}"' in _NATIVE_ARM64_PE_GATE
            for case in (
                "test_pe_arm64_opaque_predicates_preserve_native_process_result",
                "test_pe_arm64_anti_disassembly_preserves_native_process_result",
            )
        )
    )


def test_pe_x64_self_modifying_code_native_gate_requires_transaction_cases() -> None:
    run = _step(
        "Run native PE x86-64 SelfModifyingCode smoke",
        "Require complete native PE x86-64 SelfModifyingCode JUnit evidence",
    )
    require = _step(
        "Require complete native PE x86-64 SelfModifyingCode JUnit evidence",
        "Upload native PE mutation smoke report",
    )
    cases = {
        "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
        "test_pe_x64_self_modifying_code_probability_zero_is_a_byte_noop",
        "test_pe_x64_self_modifying_code_partial_write_restores_full_image",
    }

    expect("runner.os == 'Windows' && matrix.python-version == '3.12'" in run)
    expect("test_self_modifying_code_pe_x64_transactions.py" in run)
    _assert_exact_junit_gate(require, "windows-pe-self-modifying-code-x86-64.xml", cases)


def test_macho_arm64_anti_disassembly_native_gate_is_apple_silicon_scoped_and_exact() -> None:
    run = _step(
        "Run native Mach-O ARM64 AntiDisassembly cases",
        "Require complete native Mach-O ARM64 AntiDisassembly JUnit evidence",
    )
    require = _step(
        "Require complete native Mach-O ARM64 AntiDisassembly JUnit evidence",
        "Upload native Mach-O ARM64 AntiDisassembly evidence",
    )
    cases = {
        "test_macho_arm64_anti_disassembly_preserves_native_output",
        "test_macho_arm64_anti_disassembly_probability_zero_is_full_image_noop",
        "test_macho_arm64_anti_disassembly_validation_rejection_rolls_back_full_image",
        "test_macho_arm64_anti_disassembly_partial_write_restores_full_image",
    }

    expect("runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'" in run)
    expect("test_macho_arm64_anti_disassembly_native.py" in run)
    _assert_exact_junit_gate(require, "macho-arm64-anti-disassembly-native.xml", cases)
