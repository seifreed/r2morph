"""Contracts for tools required by the CI corpus tests."""

import tomllib
from pathlib import Path

import yaml
from packaging.requirements import Requirement

from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_INTEGRATION_REPRO_RETENTION_DAYS = 5
_EXPECTED_ANGR_OPTIONAL_EXTRA_COUNT = 3
_WINDOWS_TEST_REPORT_RETENTION_DAYS = 5
_NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES = 5
_NATIVE_PE_API_HASHING_JOB_TIMEOUT_MINUTES = 30
_WINDOWS_RADARE2_INSTALLER_COUNT = 4
_ELF_AARCH64_IMPORT_OBFUSCATION_TIMEOUT_MINUTES = 30
_ELF_AARCH64_IMPORT_OBFUSCATION_ARTIFACT_RETENTION_DAYS = 7
_ELF_AARCH64_FUNCTION_OUTLINING_TIMEOUT_MINUTES = 30
_ELF_AARCH64_FUNCTION_OUTLINING_ARTIFACT_RETENTION_DAYS = 7
_CROSS_FORMAT_FUNCTION_OUTLINING_ARTIFACT_RETENTION_DAYS = 7
_ELF_AARCH64_CODE_VIRTUALIZATION_TIMEOUT_MINUTES = 30
_ELF_X86_32_CODE_VIRTUALIZATION_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_CODE_MOBILITY_TIMEOUT_MINUTES = 30
_ELF_AARCH64_OPAQUE_PREDICATES_TIMEOUT_MINUTES = 30
_ELF_AARCH64_SHORT_JUMP_TIMEOUT_MINUTES = 30
_PE_ARMNT_INSTRUCTION_EXPANSION_TIMEOUT_MINUTES = 30
_PE_ARMNT_CODE_MOBILITY_TIMEOUT_MINUTES = 30
_PE_ARMNT_CODE_MOBILITY_CASE_TIMEOUT_MINUTES = 10
_PE_ARMNT_API_HASHING_JOB_TIMEOUT_MINUTES = 30
_PE_ARMNT_API_HASHING_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_A32_SECOND_FIXTURE_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_SECOND_FIXTURE_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_A32_SECOND_FIXTURE_ARTIFACT_RETENTION_DAYS = 7
_ELF_ARM32_A32_CFF_SECOND_FIXTURE_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_CFF_SECOND_FIXTURE_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_A32_CFF_SECOND_FIXTURE_ARTIFACT_RETENTION_DAYS = 7
_MACHO_ARM64_STACK_STRINGS_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM64_STACK_STRINGS_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM64_CFF_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM64_CFF_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM64_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM64_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM64_PATTERN_SUBSTITUTION_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM64_PATTERN_SUBSTITUTION_JOB_TIMEOUT_MINUTES = 30
_ELF_X86_64_PATTERN_SUBSTITUTION_JOB_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_A32_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES = 30
_ELF_AARCH64_CODE_MOBILITY_CASE_TIMEOUT_MINUTES = 10
_ELF_AARCH64_CODE_MOBILITY_JOB_TIMEOUT_MINUTES = 30
_ELF_X86_32_STACK_STRINGS_CASE_TIMEOUT_MINUTES = 10
_ELF_X86_32_STACK_STRINGS_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM64_SHORT_JUMP_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM64_SHORT_JUMP_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM32_SHORT_JUMP_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM32_SHORT_JUMP_JOB_TIMEOUT_MINUTES = 30
_PE_ARM64_IMPORT_OBFUSCATION_CASE_TIMEOUT_MINUTES = 10
_PE_ARM64_IMPORT_OBFUSCATION_JOB_TIMEOUT_MINUTES = 30
_PE_ARM64_SELF_MODIFYING_CASE_TIMEOUT_MINUTES = 10
_PE_ARM64_SELF_MODIFYING_JOB_TIMEOUT_MINUTES = 30
_ELF_ARM32_POLYMORPHIC_ENGINE_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_POLYMORPHIC_ENGINE_JOB_TIMEOUT_MINUTES = 30
_ELF_ARM32_API_HASHING_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_API_HASHING_JOB_TIMEOUT_MINUTES = 30
_MACHO_ARM32_API_HASHING_CASE_TIMEOUT_MINUTES = 10
_MACHO_ARM32_API_HASHING_JOB_TIMEOUT_MINUTES = 30
_MACHO_I386_API_HASHING_CASE_TIMEOUT_MINUTES = 10
_MACHO_I386_API_HASHING_JOB_TIMEOUT_MINUTES = 30
_MACHO_SELF_MODIFYING_CODE_CASE_TIMEOUT_MINUTES = 10
_MACHO_SELF_MODIFYING_CODE_JOB_TIMEOUT_MINUTES = 30
_BOUNDED_SHORT_JUMP_MOBILITY_TIMEOUT_MINUTES = 30
_BOUNDED_DEAD_CODE_EXPANSION_TIMEOUT_MINUTES = 30
_BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS = 7
_PE_ARMNT_DATA_FLOW_REPORT_RETENTION_DAYS = 7
_PE_CODE_MOBILITY_X86_ARTIFACT_RETENTION_DAYS = 7
_MACHO_X86_64_NOP_STEP_TIMEOUT_MINUTES = 10
_MACHO_X86_64_REGISTER_SUBSTITUTION_TIMEOUT_MINUTES = 10
_PE_POLYMORPHIC_ENGINE_TIMEOUT_MINUTES = 10
_PE_X86_CODE_VIRTUALIZATION_TIMEOUT_MINUTES = 30
_PE_X86_CODE_VIRTUALIZATION_CASE_TIMEOUT_MINUTES = 10
_PE_X86_CODE_VIRTUALIZATION_ARTIFACT_RETENTION_DAYS = 7
_PE_ARMNT_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES = 30
_PE_ARMNT_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES = 10
_PE_ARMNT_OPAQUE_PREDICATES_ARTIFACT_RETENTION_DAYS = 7
_PE_ARM64_STACK_STRINGS_JOB_TIMEOUT_MINUTES = 30
_PE_ARM64_STACK_STRINGS_CASE_TIMEOUT_MINUTES = 10
_PE_ARM64_STACK_STRINGS_ARTIFACT_RETENTION_DAYS = 7
_ELF_ARM32_A32_EXPANSION_JOB_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_EXPANSION_CASE_TIMEOUT_MINUTES = 10
_ELF_ARM32_A32_EXPANSION_ARTIFACT_RETENTION_DAYS = 7
_MACHO_X86_64_INSTRUCTION_SUBSTITUTION_JOB_TIMEOUT_MINUTES = 20
_MACHO_X86_64_DATA_FLOW_JOB_TIMEOUT_MINUTES = 30
_MACHO_X86_64_DATA_FLOW_CASE_TIMEOUT_MINUTES = 10
_MACHO_X86_64_DATA_FLOW_ARTIFACT_RETENTION_DAYS = 7
_WINDOWS_ARM64_PE_CASE_COUNT = 61
_GITHUB_ACTIONS_WORKFLOW_FILE_LIMIT_BYTES = 505_000
_ELF_ARM32_A32_SUBSTITUTIONS_TIMEOUT_MINUTES = 30
_ELF_ARM32_A32_SUBSTITUTIONS_ARTIFACT_RETENTION_DAYS = 7


def test_github_actions_workflow_files_stay_below_size_limit() -> None:
    workflows_dir = _ROOT / ".github" / "workflows"
    workflow_files = sorted((*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")))
    oversized = {
        path.relative_to(_ROOT).as_posix(): path.stat().st_size
        for path in workflow_files
        if path.stat().st_size > _GITHUB_ACTIONS_WORKFLOW_FILE_LIMIT_BYTES
    }

    expect(not oversized, f"GitHub Actions workflow files exceed 505 KB: {oversized}")


def test_native_macho_x86_64_polymorphic_engine_uses_reusable_exact_gate() -> None:
    main_path = _ROOT / ".github" / "workflows" / "ci.yml"
    main = yaml.safe_load(main_path.read_text(encoding="utf-8"))
    job = main["jobs"]["macho-x86-64-polymorphic-engine-native"]
    workflow_path = _ROOT / job["uses"].removeprefix("./")
    reusable = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    evidence_job = reusable["jobs"]["macho-x86-64-polymorphic-engine-native"]
    steps = evidence_job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact native Mach-O x86-64 PolymorphicEngine cases")
    gate = next(
        step for step in steps if step["name"] == "Require exact native Mach-O x86-64 PolymorphicEngine evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native Mach-O x86-64 PolymorphicEngine evidence")

    expect(
        job["uses"] == "./.github/workflows/macho-x86-64-polymorphic-engine-native.yml"
        and reusable.get("on", reusable.get(True)) == {"workflow_call": None}
        and evidence_job["runs-on"] == "macos-15-intel"
        and "test_macho_x86_64_polymorphic_engine_preserves_native_observables" in smoke["run"]
        and "--profile macho-x86-64-polymorphic-engine" in gate["run"]
        and gate["if"] == "always()"
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "ignore"
    )


def test_elf_arm32_substitution_second_fixture_has_exact_qemu_junit_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-arm32-a32-substitutions-second-fixture"]
    steps = job["steps"]
    toolchain = next(step for step in steps if step["name"] == "Install ARM32 execution toolchain")
    smoke = next(step for step in steps if step["name"] == "Run independent ELF ARM32 A32 substitution cases")
    gate = next(step for step in steps if step["name"] == "Require complete ELF ARM32 A32 substitution JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 substitution evidence")
    report = "elf-arm32-a32-substitutions-second-fixture.xml"

    expect(job["runs-on"] == "ubuntu-24.04" and job["timeout-minutes"] == _ELF_ARM32_A32_SUBSTITUTIONS_TIMEOUT_MINUTES)
    expect("gcc-arm-linux-gnueabihf" in toolchain["run"] and "qemu-user" in toolchain["run"])
    expect(
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py" in smoke["run"]
        and f'--junitxml="${{RUNNER_TEMP}}/{report}"' in smoke["run"]
    )
    expect(
        gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile elf-arm32-a32-substitutions-second-fixture" in gate["run"]
        and f'--report "${{RUNNER_TEMP}}/{report}"' in gate["run"]
    )
    expect(
        upload["if"] == "always()"
        and upload["with"]["path"] == f"${{{{ runner.temp }}}}/{report}"
        and upload["with"]["retention-days"] == _ELF_ARM32_A32_SUBSTITUTIONS_ARTIFACT_RETENTION_DAYS
    )


def test_ci_uses_reusable_mutation_profile_emulator_evidence_workflow() -> None:
    workflows_dir = _ROOT / ".github" / "workflows"
    ci = yaml.safe_load((workflows_dir / "ci.yml").read_text(encoding="utf-8"))
    reusable = yaml.safe_load((workflows_dir / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8"))

    caller = ci["jobs"]["mutation-profile-emulator-evidence"]
    expect(
        caller["uses"] == "./.github/workflows/mutation-profile-emulator-evidence.yml"
        and reusable["on"]["workflow_call"] is None
        and reusable["env"]["PYTHONUNBUFFERED"] == "1"
        and {
            "elf-aarch64-short-jump-emulator",
            "elf-arm32-a32-short-jump-emulator",
            "bounded-short-jump-and-mobility-emulator",
            "bounded-deadcode-and-x86-expansion-emulator",
            "elf-arm32-a32-data-flow-second-fixture",
            "pe-x86-code-virtualization-emulator",
            "pe-armnt-thumb-opaque-predicates",
            "pe-arm64-stack-strings-preview-emulator",
            "elf-arm32-a32-instruction-expansion-second-fixture",
        }
        <= reusable["jobs"].keys()
    )


def test_pe_x86_code_virtualization_requires_exact_unicorn_junit_evidence() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-x86-code-virtualization-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run PE32 x86 CodeVirtualization Unicorn cases")
    gate = next(step for step in steps if step["name"] == "Require complete PE32 x86 CodeVirtualization JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE32 x86 CodeVirtualization emulator evidence")
    required_cases = (
        "test_fixed_image_cave_and_installation_on_supported_ia32_images[code_virtualization_pe_x86.exe]",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_pe_x86.exe]",
        "test_public_pass_probability_zero_is_full_image_noop",
        "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_pe_x86.exe]",
        "test_public_pass_rejects_relocatable_or_referenced_cave_images[code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_after_trampoline_write_failure[code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_pe_x86.exe]",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_X86_CODE_VIRTUALIZATION_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_X86_CODE_VIRTUALIZATION_CASE_TIMEOUT_MINUTES
        and "unicorn" in " ".join(step.get("run", "") for step in steps)
        and "tests/integration/test_code_virtualization_x86_32_backend.py" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/pe-x86-code-virtualization-emulator.xml"' in smoke["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _PE_X86_CODE_VIRTUALIZATION_ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/pe-x86-code-virtualization-emulator.xml"
    )


def test_pe_armnt_thumb_opaque_predicates_require_exact_unicorn_junit_evidence() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-armnt-thumb-opaque-predicates"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run PE ARMNT Thumb OpaquePredicates Unicorn cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete PE ARMNT Thumb OpaquePredicates JUnit evidence"
    )

    upload = next(step for step in steps if step["name"] == "Upload PE ARMNT Thumb OpaquePredicates emulator evidence")
    required_cases = (
        "test_pe_armnt_thumb_opaque_predicate_preserves_emulated_observables",
        "test_pe_armnt_thumb_opaque_predicate_rejects_non_nop_prefix_without_writes",
        "test_pe_armnt_thumb_opaque_predicate_probability_zero_is_full_image_noop",
        "test_pe_armnt_thumb_opaque_predicate_partial_write_restores_full_image",
        "test_pe_armnt_thumb_opaque_predicate_validation_rejection_restores_full_image",
        "test_pe_armnt_thumb_opaque_predicate_validation_exception_restores_full_image",
        "test_thumb_conditional_branch_encoder_checks_condition_alignment_and_range",
        "test_pe_armnt_thumb_candidate_with_relocation_is_rejected",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARMNT_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_ARMNT_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES
        and "unicorn" in " ".join(step.get("run", "") for step in steps)
        and "tests/integration/test_pe_armnt_thumb_opaque_predicates.py" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/pe-armnt-thumb-opaque-predicates.xml"' in smoke["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _PE_ARMNT_OPAQUE_PREDICATES_ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-opaque-predicates.xml"
    )


def test_pe_arm64_stack_strings_preview_requires_exact_unicorn_junit_evidence() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-arm64-stack-strings-preview-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run PE AArch64 StackStrings Unicorn cases")
    gate = next(step for step in steps if step["name"] == "Require complete PE AArch64 StackStrings JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE AArch64 StackStrings emulator evidence")
    required_cases = (
        "test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result",
        "test_pe_arm64_stack_strings_probability_zero_is_full_image_noop",
        "test_pe_arm64_stack_strings_rejects_unsupported_reference_without_writes",
        "test_pe_arm64_stack_strings_partial_write_restores_full_image",
        "test_pe_arm64_stack_strings_validation_rejection_restores_full_image",
        "test_pe_arm64_stack_strings_validation_exception_restores_full_image",
        "test_pe_arm64_stack_strings_second_fixture_preserves_emulated_result",
        "test_pe_arm64_stack_strings_second_fixture_probability_zero_is_full_image_noop",
        "test_pe_arm64_stack_strings_second_fixture_partial_write_restores_full_image",
        "test_pe_arm64_stack_strings_second_fixture_validation_rejection_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARM64_STACK_STRINGS_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_ARM64_STACK_STRINGS_CASE_TIMEOUT_MINUTES
        and "unicorn" in " ".join(step.get("run", "") for step in steps)
        and "tests/integration/test_stack_strings_pe_arm64.py" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/pe-aarch64-stack-strings.xml"' in smoke["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _PE_ARM64_STACK_STRINGS_ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/pe-aarch64-stack-strings.xml"
    )


def test_elf_arm32_a32_instruction_expansion_second_fixture_requires_exact_unicorn_junit_evidence() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm32-a32-instruction-expansion-second-fixture"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run independent ELF ARM32 A32 InstructionExpansion cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete ELF ARM32 A32 InstructionExpansion JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 InstructionExpansion evidence")
    required_cases = (
        "test_elf_arm32_a32_instruction_expansion_second_fixture_preserves_state",
        "test_elf_arm32_a32_instruction_expansion_second_fixture_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_instruction_expansion_second_fixture_partial_write_restores_full_image",
        "test_elf_arm32_a32_instruction_expansion_second_fixture_validation_rejection_restores_full_image",
        "test_elf_arm32_a32_instruction_expansion_mov_register_to_orr_preserves_state",
        "test_elf_arm32_a32_instruction_expansion_bic_matches_all_register_and_nzcv_states",
        "test_elf_arm32_a32_instruction_expansion_bic_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_instruction_expansion_bic_partial_write_restores_full_image",
        "test_elf_arm32_a32_instruction_expansion_bic_validation_rejection_restores_full_image",
        "test_elf_arm32_a32_instruction_expansion_rejects_flag_setting_movs",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_A32_EXPANSION_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _ELF_ARM32_A32_EXPANSION_CASE_TIMEOUT_MINUTES
        and "clang lld" in " ".join(step.get("run", "") for step in steps)
        and "unicorn" in " ".join(step.get("run", "") for step in steps)
        and "tests/integration/test_instruction_expansion_elf_arm32_a32_second_fixture.py" in smoke["run"]
        and "tests/integration/test_instruction_expansion_elf_arm32_a32_bic.py" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/elf-arm32-a32-instruction-expansion-second-fixture.xml"' in smoke["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _ELF_ARM32_A32_EXPANSION_ARTIFACT_RETENTION_DAYS
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-instruction-expansion-second-fixture.xml"
    )


def test_new_bounded_profiles_have_exact_transactional_gates() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))

    mobility = workflow["jobs"]["pe-armnt-thumb-code-mobility-emulator"]
    mobility_steps = mobility["steps"]
    mobility_smoke = next(step for step in mobility_steps if step["name"] == "Run PE ARMNT Thumb CodeMobility cases")
    mobility_gate = next(
        step for step in mobility_steps if step["name"] == "Require complete PE ARMNT Thumb CodeMobility JUnit evidence"
    )
    mobility_cases = (
        "test_thumb_branch_encoder_checks_alignment_and_signed_range",
        "test_pe_armnt_thumb_code_mobility_moves_return_block_and_preserves_state",
        "test_pe_armnt_thumb_code_mobility_rejects_pc_relative_return_block_without_writes",
        "test_pe_armnt_thumb_code_mobility_rejects_dll_images_without_writes",
        "test_pe_armnt_thumb_code_mobility_probability_zero_is_full_image_noop",
        "test_pe_armnt_thumb_code_mobility_partial_write_restores_full_image",
        "test_pe_armnt_thumb_code_mobility_entry_partial_write_restores_cave_and_full_image",
        "test_pe_armnt_thumb_code_mobility_validation_rejection_restores_full_image",
        "test_pe_armnt_thumb_code_mobility_validation_exception_restores_full_image",
    )
    expect(
        mobility["runs-on"] == "ubuntu-24.04"
        and mobility["timeout-minutes"] == _PE_ARMNT_CODE_MOBILITY_TIMEOUT_MINUTES
        and mobility_smoke["timeout-minutes"] == _PE_ARMNT_CODE_MOBILITY_CASE_TIMEOUT_MINUTES
    )
    expect(
        "tests/integration/test_code_mobility_pe_armnt_thumb.py" in mobility_smoke["run"]
        and mobility_gate["if"] == "always()"
        and all(case in mobility_gate["run"] for case in mobility_cases)
        and "len(cases) != len(required)" in mobility_gate["run"]
    )

    polymorphic = workflow["jobs"]["pe-x86-polymorphic-engine-native"]
    polymorphic_steps = polymorphic["steps"]
    polymorphic_smoke = next(
        step for step in polymorphic_steps if step["name"] == "Run native PE x86 PolymorphicEngine cases"
    )
    polymorphic_gate = next(
        step
        for step in polymorphic_steps
        if step["name"] == "Require complete native PE x86 PolymorphicEngine JUnit evidence"
    )
    polymorphic_cases = (
        "test_native_pe_x86_polymorphic_engine_preserves_execution",
        "test_native_pe_x86_polymorphic_engine_disabled_stages_are_full_image_noop",
        "test_native_pe_x86_polymorphic_engine_child_noop_keeps_image_unchanged",
        "test_native_pe_x86_polymorphic_engine_partial_write_failure_restores_full_image",
    )
    expect(
        polymorphic["runs-on"] == "windows-latest"
        and "msys2/setup-msys2@v2" in " ".join(step.get("uses", "") for step in polymorphic_steps)
        and "tests/integration/test_polymorphic_engine_pe_x86_native.py" in polymorphic_smoke["run"]
        and polymorphic_gate["shell"] == "pwsh"
        and "SelectNodes('//failure | //error | //skipped')" in polymorphic_gate["run"]
        and all(case in polymorphic_gate["run"] for case in polymorphic_cases)
    )


def test_elf_arm32_data_flow_second_fixture_has_exact_junit_gate() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm32-a32-data-flow-second-fixture"]
    steps = job["steps"]
    install = next(step for step in steps if step["name"] == "Install A32 fixture toolchain")
    run = next(step for step in steps if step["name"] == "Run independent ELF ARM32 A32 DataFlowMutation cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete independent ELF ARM32 A32 DataFlowMutation JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload independent ELF ARM32 A32 DataFlowMutation evidence"
    )
    cases = (
        "test_elf_arm32_a32_data_flow_second_fixture_preserves_abi",
        "test_elf_arm32_a32_data_flow_second_fixture_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_data_flow_second_fixture_partial_write_restores_full_image",
    )
    main_ci = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    existing_gate = next(
        step
        for step in main_ci["jobs"]["integration-tests"]["steps"]
        if step["name"] == "Run ELF ARM32 A32 DataFlowMutation transactional cases"
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_A32_SECOND_FIXTURE_TIMEOUT_MINUTES
        and run["timeout-minutes"] == _ELF_ARM32_A32_SECOND_FIXTURE_CASE_TIMEOUT_MINUTES
        and "clang lld" in install["run"]
        and "test_data_flow_mutation_elf_arm32_a32.py" in run["run"]
        and '-k "not second_fixture"' in existing_gate["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in cases)
        and "len(cases) != len(required)" in gate["run"]
        and "bad = report.findall" in gate["run"]
    )
    expect(
        upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _ELF_ARM32_A32_SECOND_FIXTURE_ARTIFACT_RETENTION_DAYS
    )


def test_elf_arm32_control_flow_flattening_second_fixture_has_exact_junit_gate() -> None:
    workflow_path = _ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm32-a32-control-flow-flattening-second-fixture"]
    steps = job["steps"]
    install = next(step for step in steps if step["name"] == "Install A32 fixture toolchain")
    run = next(step for step in steps if step["name"] == "Run independent ELF ARM32 A32 ControlFlowFlattening cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete independent ELF ARM32 A32 ControlFlowFlattening JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload independent ELF ARM32 A32 ControlFlowFlattening evidence"
    )
    cases = (
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_preserves_emulated_state",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_partial_write_restores_full_image",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_validation_rejection_restores_full_image",
    )
    main_ci = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    existing_gate = next(
        step
        for step in main_ci["jobs"]["integration-tests"]["steps"]
        if step["name"] == "Run ELF ARM32 A32 ControlFlowFlattening transactional cases"
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_A32_CFF_SECOND_FIXTURE_TIMEOUT_MINUTES
        and run["timeout-minutes"] == _ELF_ARM32_A32_CFF_SECOND_FIXTURE_CASE_TIMEOUT_MINUTES
        and "clang lld" in install["run"]
        and "test_control_flow_flattening_elf_arm32_a32.py" in run["run"]
        and '-k "not second_fixture"' in existing_gate["run"]
    )
    expect(
        gate["if"] == "always()"
        and all(case in gate["run"] for case in cases)
        and "len(cases) != len(required)" in gate["run"]
        and "bad = report.findall" in gate["run"]
    )
    expect(
        upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _ELF_ARM32_A32_CFF_SECOND_FIXTURE_ARTIFACT_RETENTION_DAYS
    )


def test_ubuntu_ci_installs_clang_for_compiler_generated_corpus() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ubuntu_setup = workflow.split("Install system dependencies (Ubuntu)", 1)[1].split(
        "Install system dependencies (macOS)", 1
    )[0]

    required_tools = {"build-essential", "clang", "gcc-arm-linux-gnueabihf", "gcc-aarch64-linux-gnu"}
    expect(
        required_tools <= set(ubuntu_setup.split())
        and "packages.microsoft.com" in ubuntu_setup
        and 'sudo mv "$source" "$source.disabled-for-ci"' in ubuntu_setup
        and "apt-get -o Acquire::Retries=3" in ubuntu_setup
    )


def test_ci_radare2_installers_pin_verified_release_626() -> None:
    shell_installer = (_ROOT / ".github" / "scripts" / "install_radare2.sh").read_text(encoding="utf-8")
    ci_workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    differential_workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")

    expect(
        'readonly version="6.2.6"' in shell_installer
        and '"0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f"' in shell_installer
        and ci_workflow.count('$version = "6.2.6"') == _WINDOWS_RADARE2_INSTALLER_COUNT
        and ci_workflow.count('$expectedSha256 = "c648e354dd584b14ba31d0244feb338c7506eb5b55b8cb4f09b06ee0507de54f"')
        == _WINDOWS_RADARE2_INSTALLER_COUNT
        and '$version = "6.2.6"' in differential_workflow
        and '$expectedSha256 = "c648e354dd584b14ba31d0244feb338c7506eb5b55b8cb4f09b06ee0507de54f"'
        in differential_workflow
    )


def test_unicorn_is_unconditionally_installed_by_test_extras() -> None:
    requirements = (_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    optional_dependencies = project["project"]["optional-dependencies"]
    expected = ["unicorn>=2.0.0"]

    unicorn_requirements = [line for line in requirements if line.lower().startswith("unicorn")]
    unicorn_extras = [
        dependency
        for extra in ("dev", "devirtualization", "all")
        for dependency in optional_dependencies[extra]
        if dependency.lower().startswith("unicorn")
    ]

    expect(unicorn_requirements == expected and unicorn_extras == expected * 3)


def test_elf_aarch64_import_obfuscation_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-import-obfuscation-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 ImportObfuscation emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == ("Require complete ELF AArch64 ImportObfuscation emulator JUnit evidence")
    )

    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 ImportObfuscation emulator evidence")
    required_cases = (
        "test_elf_aarch64_import_obfuscation_preserves_plt_behavior",
        "test_elf_aarch64_import_obfuscation_probability_zero_is_full_image_noop",
        "test_elf_aarch64_import_obfuscation_rejects_pie_without_changes",
        "test_elf_aarch64_import_obfuscation_rejects_symbol_owned_cave",
        "test_elf_aarch64_import_obfuscation_rejects_entrypoint_cave",
        "test_elf_aarch64_import_obfuscation_rejects_unsupported_relocation_without_changes",
        "test_elf_aarch64_import_obfuscation_rejection_leaves_calls_and_caves_unchanged",
        "test_elf_aarch64_import_obfuscation_restores_failed_stub_write",
        "test_elf_aarch64_import_obfuscation_rolls_back_partial_write_failure",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_IMPORT_OBFUSCATION_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-import-obfuscation-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-import-obfuscation-emulator.xml"
        and upload["with"]["retention-days"] == _ELF_AARCH64_IMPORT_OBFUSCATION_ARTIFACT_RETENTION_DAYS
    )


def test_elf_aarch64_short_jump_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-aarch64-short-jump-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 ShortJumpPatching emulator cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete ELF AArch64 ShortJumpPatching JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 ShortJumpPatching emulator evidence")
    required_cases = (
        "test_elf_aarch64_file_offset_accepts_both_radare2_address_forms",
        "test_elf_aarch64_short_jump_patching_preserves_full_emulated_state",
        "test_elf_aarch64_probability_zero_is_full_image_noop",
        "test_elf_aarch64_unsafe_image_is_rejected_without_writes[dynamic]",
        "test_elf_aarch64_unsafe_image_is_rejected_without_writes[relocation]",
        "test_elf_aarch64_unsafe_image_is_rejected_without_writes[no_slack]",
        "test_elf_aarch64_partial_patch_write_is_rolled_back",
        "test_elf_aarch64_validator_rejection_restores_full_image",
        "test_elf_aarch64_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_SHORT_JUMP_TIMEOUT_MINUTES
        and "tests/integration/test_short_jump_patching_elf_aarch64.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-short-jump-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-short-jump-emulator.xml"
        and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS
    )


def test_pe_armnt_instruction_expansion_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-armnt-thumb-instruction-expansion-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run PE ARMNT Thumb InstructionExpansion emulator cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete PE ARMNT Thumb InstructionExpansion JUnit evidence"
    )

    upload = next(
        step for step in steps if step["name"] == "Upload PE ARMNT Thumb InstructionExpansion emulator evidence"
    )
    required_cases = (
        "test_pe_arm32_instruction_expansion_preserves_thumb2_registers_and_flags",
        "test_pe_arm32_thumb_shift_rewrite_matches_across_register_values_and_flags[",
        "test_pe_arm32_instruction_expansion_probability_zero_preserves_full_image",
        "test_pe_arm32_instruction_expansion_rejects_control_flow_candidate_without_writes",
        "test_pe_arm32_instruction_expansion_rolls_back_after_partial_write",
        "test_pe_arm32_instruction_expansion_validation_rejection_rolls_back",
        "test_pe_arm32_instruction_expansion_validation_exception_rolls_back_and_propagates",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARMNT_INSTRUCTION_EXPANSION_TIMEOUT_MINUTES
        and "tests/integration/test_pe_arm32_instruction_expansion_thumb.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/pe-armnt-thumb-instruction-expansion-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and "len(cases) != 30" in gate["run"]
        and "len(expanded) != 24" in gate["run"]
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-instruction-expansion-emulator.xml"
        and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS
    )


def test_bounded_short_jump_and_mobility_profiles_require_complete_junit_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["bounded-short-jump-and-mobility-emulator"]
    steps = job["steps"]
    profiles = {
        "PE ARMNT Thumb ShortJumpPatching": {
            "file": "tests/integration/test_short_jump_patching_pe_armnt_thumb.py",
            "report": "pe-armnt-thumb-short-jump-emulator.xml",
            "cases": (
                "test_pe_armnt_thumb_short_jump_patch_preserves_execution_and_image_identity",
                "test_pe_armnt_thumb_short_jump_patch_rejects_non_nop_slack_without_writes",
                "test_short_jump_patch_rejects_non_armnt_pe_machine_without_writes",
                "test_pe_armnt_thumb_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_partial_patch_write_is_rolled_back",
                "test_pe_armnt_thumb_validator_rejection_restores_full_image",
                "test_pe_armnt_thumb_validator_exception_restores_full_image",
                "test_thumb_wide_branch_encoder_rejects_unaligned_and_out_of_range_targets",
                "test_pe_armnt_thumb_exact_candidate_rejects_relocation_and_xref_into_slack",
            ),
        },
        "Mach-O x86 ShortJumpPatching": {
            "file": "tests/integration/test_macho_x86_short_jump_patching.py",
            "report": "macho-x86-short-jump-emulator.xml",
            "cases": (
                "test_macho_x86_short_jump_patching_preserves_count_zero_branch",
                "test_macho_x86_short_jump_probability_zero_is_full_image_noop",
                "test_macho_x86_short_jump_rejects_non_nop_slack_without_writes",
                "test_macho_x86_short_jump_partial_write_restores_full_image",
                "test_macho_x86_short_jump_validation_rejection_restores_full_image",
                "test_macho_x86_short_jump_validation_exception_restores_full_image",
            ),
        },
        "Mach-O x86 CodeMobility": {
            "file": "tests/integration/test_macho_x86_code_mobility.py",
            "report": "macho-x86-code-mobility-emulator.xml",
            "cases": (
                "test_macho_x86_code_mobility_preserves_emulated_observables",
                "test_macho_x86_code_mobility_probability_zero_preserves_full_image",
                "test_macho_x86_code_mobility_rejects_non_relocatable_instruction_without_writes",
                "test_macho_x86_code_mobility_partial_entry_write_restores_full_object",
                "test_macho_x86_code_mobility_validation_failure_restores_full_object[reject]",
                "test_macho_x86_code_mobility_validation_failure_restores_full_object[raise]",
            ),
        },
    }

    expect(job["runs-on"] == "ubuntu-24.04" and job["timeout-minutes"] == _BOUNDED_SHORT_JUMP_MOBILITY_TIMEOUT_MINUTES)
    expect("unicorn lief" in " ".join(step.get("run", "") for step in steps))
    for profile, evidence in profiles.items():
        smoke = next(step for step in steps if step["name"] == f"Run {profile} emulator cases")
        gate = next(step for step in steps if step["name"] == f"Require complete {profile} JUnit evidence")
        upload = next(step for step in steps if step["name"] == f"Upload {profile} emulator evidence")
        if "profile" in evidence:
            gate_contract = (
                "scripts/validate_junit_evidence.py" in gate["run"]
                and f"--profile {evidence['profile']}" in gate["run"]
                and f"--report ${{RUNNER_TEMP}}/{evidence['report']}" in gate["run"]
            )
        else:
            gate_contract = (
                all(case in gate["run"] for case in evidence["cases"])
                and "len(cases) != len(required)" in gate["run"]
                and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
            )
        expect(
            evidence["file"] in smoke["run"]
            and f'--junitxml="${{RUNNER_TEMP}}/{evidence["report"]}"' in smoke["run"]
            and gate["if"] == "always()"
            and gate_contract
            and upload["if"] == "always()"
            and upload["with"]["path"] == f"${{{{ runner.temp }}}}/{evidence['report']}"
            and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS,
            profile,
        )


def test_bounded_macho_maturity_matrix_runs_each_exact_profile_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["bounded-macho-mutation-profiles"]
    expected = {
        "macho-arm32-code-mobility": "tests/integration/test_code_mobility_macho_arm32.py",
        "macho-arm64-code-mobility": "tests/integration/test_code_mobility_macho_arm64.py",
        "macho-arm32-constant-unfolding": "tests/integration/test_macho_arm32_constant_unfolding.py",
        "macho-x86-64-constant-unfolding": "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py",
        "macho-arm32-function-outlining": "tests/integration/test_function_outlining_macho_arm32.py",
        "macho-arm64-function-outlining": "tests/integration/test_function_outlining_macho_arm64.py",
        "macho-i386-function-outlining": "tests/integration/test_macho_x86_function_outlining.py",
        "macho-i386-stack-strings": "tests/integration/test_macho_x86_stack_strings.py",
    }
    matrix = job["strategy"]["matrix"]["include"]
    expect(job["runs-on"] == "ubuntu-24.04" and job["timeout-minutes"] == _BOUNDED_SHORT_JUMP_MOBILITY_TIMEOUT_MINUTES)
    expect({item["profile"]: item["module"] for item in matrix} == expected)
    steps = job["steps"]
    expect("clang lld" in " ".join(step.get("run", "") for step in steps))
    expect("unicorn lief" in " ".join(step.get("run", "") for step in steps))
    expect("defusedxml" in " ".join(step.get("run", "") for step in steps))
    smoke = next(step for step in steps if step["name"] == "Run ${{ matrix.label }} cases")
    gate = next(step for step in steps if step["name"] == "Require exact ${{ matrix.label }} evidence")
    upload = next(step for step in steps if step["name"] == "Upload ${{ matrix.label }} evidence")
    expect(
        '"${{ matrix.module }}"' in smoke["run"]
        and "--junitxml=" in smoke["run"]
        and "${{ matrix.report }}" in smoke["run"]
        and gate["if"] == "always()"
        and '--profile "${{ matrix.profile }}"' in gate["run"]
        and upload["if"] == "always()"
        and "${{ matrix.profile }}" in upload["with"]["name"]
        and "${{ matrix.report }}" in upload["with"]["path"]
        and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS
    )


def test_native_macho_x86_64_stack_strings_gate_is_host_specific_and_exact() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "macho-x86-64-native-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["stack-strings"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O StackStrings cases")
    gate = next(step for step in steps if step["name"] == "Require complete native x86-64 Mach-O StackStrings evidence")
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O StackStrings evidence")
    expect(
        job["runs-on"] == "macos-15-intel" and job["timeout-minutes"] == _BOUNDED_SHORT_JUMP_MOBILITY_TIMEOUT_MINUTES
    )
    expect("test_macho_x86_64_stack_strings" in smoke["run"])
    expect("macho-x86-64-stack-strings-native.xml" in smoke["run"])
    expect(gate["if"] == "always()" and "--profile macho-x86-64-stack-strings" in gate["run"])
    expect(
        upload["if"] == "always()" and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS
    )


def test_bounded_dead_code_and_instruction_expansion_profiles_require_complete_junit_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["bounded-deadcode-and-x86-expansion-emulator"]
    steps = job["steps"]
    profiles = {
        "Mach-O x86 InstructionExpansion": {
            "file": "tests/integration/test_macho_x86_instruction_expansion.py",
            "report": "macho-x86-instruction-expansion-emulator.xml",
            "cases": (
                "test_macho_x86_instruction_expansion_preserves_defined_flags_and_branch",
                "test_macho_x86_instruction_expansion_probability_zero_is_full_image_noop",
                "test_macho_x86_instruction_expansion_rejects_unsafe_candidate_without_writes",
                "test_macho_x86_instruction_expansion_partial_write_restores_full_image",
                "test_macho_x86_instruction_expansion_validation_rejection_restores_full_image",
                "test_macho_x86_instruction_expansion_validation_exception_restores_full_image",
            ),
        },
        "Mach-O ARM32 InstructionExpansion": {
            "file": "tests/integration/test_macho_arm32_instruction_expansion.py",
            "report": "macho-arm32-instruction-expansion-emulator.xml",
            "profile": "macho-arm32-instruction-expansion",
            "cases": (
                "test_macho_arm32_instruction_expansion_mutates_one_object_instruction",
                "test_macho_arm32_instruction_expansion_probability_zero_is_full_image_noop",
                "test_macho_arm32_instruction_expansion_rejects_unsafe_candidate_without_writes",
                "test_macho_arm32_instruction_expansion_partial_write_restores_full_image",
                "test_macho_arm32_instruction_expansion_validation_rejection_restores_full_image",
                "test_macho_arm32_instruction_expansion_validation_exception_restores_full_image",
            ),
        },
        "Mach-O ARM32 DeadCodeInjection": {
            "file": "tests/integration/test_macho_arm32_dead_code_injection.py",
            "report": "macho-arm32-dead-code-injection-emulator.xml",
            "cases": (
                "test_macho_arm32_dead_code_injection_replaces_one_nop_object_instruction",
                "test_macho_arm32_dead_code_injection_probability_zero_preserves_full_image",
                "test_macho_arm32_dead_code_injection_rejects_non_nop_candidate_without_writes",
                "test_macho_arm32_dead_code_injection_partial_write_restores_full_image",
                "test_macho_arm32_dead_code_injection_validator_rejection_restores_full_image",
                "test_macho_arm32_dead_code_injection_validator_exception_restores_full_image",
            ),
        },
        "Mach-O ARM32 InstructionSubstitution": {
            "file": "tests/integration/test_macho_arm32_instruction_substitution.py",
            "report": "macho-arm32-instruction-substitution-emulator.xml",
            "cases": (
                "test_macho_arm32_instruction_substitution_mutates_one_object_instruction",
                "test_macho_arm32_instruction_substitution_probability_zero_preserves_full_image",
                "test_macho_arm32_instruction_substitution_partial_write_restores_full_image",
                "test_macho_arm32_instruction_substitution_validation_rejection_restores_full_image",
                "test_macho_arm32_instruction_substitution_validation_exception_restores_full_image",
            ),
        },
        "Mach-O ARM32 RegisterSubstitution": {
            "file": "tests/integration/test_macho_arm32_register_substitution.py",
            "report": "macho-arm32-register-substitution-emulator.xml",
            "cases": (
                "test_macho_arm32_register_substitution_mutates_one_object_instruction",
                "test_macho_arm32_register_substitution_probability_zero_preserves_full_image",
                "test_macho_arm32_register_substitution_partial_write_restores_full_image",
                "test_macho_arm32_register_substitution_validation_rejection_restores_full_image",
                "test_macho_arm32_register_substitution_validation_exception_restores_full_image",
            ),
        },
        "Mach-O x86 RegisterSubstitution": {
            "file": "tests/integration/test_macho_x86_register_substitution.py",
            "report": "macho-x86-register-substitution-emulator.xml",
            "cases": (
                "test_macho_x86_register_substitution_mutates_one_object_instruction",
                "test_macho_x86_register_substitution_probability_zero_preserves_full_image",
                "test_macho_x86_register_substitution_unsupported_encoding_is_noop",
                "test_macho_x86_register_substitution_partial_write_restores_full_image",
                "test_macho_x86_register_substitution_validation_rejection_restores_full_image",
            ),
        },
        "Mach-O x86 DeadCodeInjection": {
            "file": "tests/integration/test_macho_x86_dead_code_injection.py",
            "report": "macho-x86-dead-code-injection-emulator.xml",
            "cases": (
                "test_macho_x86_dead_code_injection_replaces_only_object_padding",
                "test_macho_x86_dead_code_injection_probability_zero_preserves_full_object",
                "test_macho_x86_dead_code_injection_rejects_referenced_padding_without_writes",
                "test_macho_x86_dead_code_injection_partial_write_restores_full_object",
                "test_macho_x86_dead_code_injection_validator_rejection_restores_full_object",
            ),
        },
        "PE ARMNT Thumb InstructionSubstitution": {
            "file": "tests/integration/test_pe_arm32_instruction_substitution_thumb.py",
            "report": "pe-armnt-thumb-instruction-substitution-emulator.xml",
            "cases": (
                "test_pe_arm32_instruction_substitution_replaces_only_thumb_nop",
                "test_pe_arm32_instruction_substitution_probability_zero_is_full_image_noop",
                "test_pe_arm32_instruction_substitution_skips_unsupported_size_rewrite_without_writes",
                "test_pe_arm32_instruction_substitution_partial_write_restores_full_image",
                "test_pe_arm32_instruction_substitution_validator_rejection_restores_full_image",
            ),
        },
        "PE ARMNT Thumb RegisterSubstitution": {
            "file": "tests/integration/test_pe_arm32_register_substitution_thumb.py",
            "report": "pe-armnt-thumb-register-substitution-emulator.xml",
            "cases": (
                "test_pe_arm32_register_substitution_renames_only_local_thumb_register",
                "test_pe_arm32_register_substitution_probability_zero_is_full_image_noop",
                "test_pe_arm32_register_substitution_rejects_oversized_rewrite_without_writes",
                "test_pe_arm32_register_substitution_partial_group_write_restores_full_image",
                "test_pe_arm32_register_substitution_validator_rejection_restores_full_image",
            ),
        },
        "PE ARMNT Thumb ConstantUnfolding": {
            "file": "tests/integration/test_pe_armnt_constant_unfolding_thumb.py",
            "report": "pe-armnt-thumb-constant-unfolding-emulator.xml",
            "cases": (
                "test_thumb_zero_unfold_keeps_other_architecture_forms[arch_info0]",
                "test_thumb_zero_unfold_keeps_other_architecture_forms[arch_info1]",
                "test_thumb_zero_unfold_keeps_other_architecture_forms[arch_info2]",
                "test_thumb_zero_unfold_does_not_target_high_registers",
                "test_pe_armnt_constant_unfolding_preserves_thumb_register_and_flags",
                "test_pe_armnt_constant_unfolding_probability_zero_is_full_image_noop",
                "test_pe_armnt_constant_unfolding_rejects_unsupported_candidate_without_writes",
                "test_pe_armnt_constant_unfolding_partial_write_restores_full_image",
                "test_pe_armnt_constant_unfolding_validation_rejection_restores_full_image",
            ),
        },
        "PE ARMNT Thumb FunctionOutlining": {
            "file": "tests/integration/test_function_outlining_pe_armnt_thumb.py",
            "report": "pe-armnt-thumb-function-outlining-emulator.xml",
            "cases": (
                "test_pe_armnt_thumb_function_outlining_preserves_emulated_state",
                "test_pe_armnt_thumb_function_outlining_rejects_pc_relative_instructions_without_writes",
                "test_pe_armnt_thumb_function_outlining_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_function_outlining_partial_write_restores_full_image",
                "test_pe_armnt_thumb_function_outlining_validator_rejection_restores_full_image",
                "test_pe_armnt_thumb_function_outlining_validator_exception_restores_full_image",
            ),
        },
        "PE ARMNT Thumb StringObfuscation": {
            "file": "tests/integration/test_pe_arm64_string_obfuscation.py",
            "report": "pe-armnt-thumb-string-obfuscation-emulator.xml",
            "cases": (
                "test_pe_arm32_string_obfuscation_mutates_only_unreferenced_data",
                "test_pe_arm32_string_obfuscation_probability_zero_is_full_image_noop",
                "test_pe_arm32_string_obfuscation_partial_write_restores_full_image",
                "test_pe_arm32_string_obfuscation_validation_rejection_restores_full_image",
                "test_pe_arm32_string_obfuscation_validation_exception_restores_full_image",
            ),
        },
        "32-bit Mach-O StringObfuscation": {
            "file": "tests/integration/test_macho_32bit_string_obfuscation.py",
            "report": "macho-32bit-string-obfuscation.xml",
            "run_step": "Run 32-bit Mach-O StringObfuscation structural cases",
            "upload_step": "Upload 32-bit Mach-O StringObfuscation evidence",
            "cases": (
                "test_macho_x86_string_obfuscation_mutates_unreferenced_object_data",
                "test_macho_arm32_string_obfuscation_mutates_unreferenced_object_data",
                "test_macho_string_obfuscation_probability_zero_is_full_object_noop[x86]",
                "test_macho_string_obfuscation_probability_zero_is_full_object_noop[arm32]",
                "test_macho_string_obfuscation_partial_write_restores_full_object[x86]",
                "test_macho_string_obfuscation_partial_write_restores_full_object[arm32]",
                "test_macho_string_obfuscation_validation_rejection_restores_full_object[x86]",
                "test_macho_string_obfuscation_validation_rejection_restores_full_object[arm32]",
                "test_macho_string_obfuscation_validation_exception_restores_full_object[x86]",
                "test_macho_string_obfuscation_validation_exception_restores_full_object[arm32]",
            ),
        },
        "PE ARMNT Thumb ControlFlowFlattening": {
            "file": "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py",
            "report": "pe-armnt-thumb-control-flow-flattening-emulator.xml",
            "cases": (
                "test_pe_armnt_thumb_control_flow_flattening_preserves_emulated_observables",
                "test_pe_armnt_thumb_control_flow_flattening_rejects_non_nop_prefix_and_mutates_only_valid_suffix",
                "test_pe_armnt_thumb_control_flow_flattening_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_control_flow_flattening_partial_write_restores_full_image",
                "test_pe_armnt_thumb_control_flow_flattening_validator_rejection_restores_full_image",
            ),
        },
        "PE ARMNT Thumb AntiDisassembly": {
            "file": "tests/integration/test_anti_disassembly_pe_armnt_thumb.py",
            "report": "pe-armnt-thumb-anti-disassembly-emulator.xml",
            "cases": (
                "test_pe_armnt_thumb_anti_disassembly_preserves_emulated_state",
                "test_pe_armnt_thumb_anti_disassembly_rejects_non_nops_without_writes",
                "test_pe_armnt_thumb_anti_disassembly_rejects_xref_into_decoy_without_writes",
                "test_pe_armnt_thumb_anti_disassembly_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_anti_disassembly_partial_write_restores_full_image",
                "test_pe_armnt_thumb_anti_disassembly_validation_rejection_restores_full_image",
            ),
        },
        "Mach-O ARM32 BlockReordering": {
            "file": "tests/integration/test_block_reordering_macho_arm32.py",
            "report": "macho-arm32-block-reordering-emulator.xml",
            "cases": (
                "test_macho_arm32_block_reordering_preserves_emulated_state",
                "test_macho_arm32_block_reordering_rejects_external_xrefs_without_writes",
                "test_macho_arm32_block_reordering_rejects_unsupported_instructions_without_writes",
                "test_macho_arm32_block_reordering_probability_zero_is_full_object_noop",
                "test_macho_arm32_block_reordering_partial_write_restores_full_object",
                "test_macho_arm32_block_reordering_validator_rejection_restores_full_object",
            ),
        },
        "Mach-O x86 BlockReordering": {
            "file": "tests/integration/test_macho_x86_block_reordering.py",
            "report": "macho-x86-block-reordering-emulator.xml",
            "cases": (
                "test_macho_x86_block_reordering_preserves_emulated_observables",
                "test_macho_x86_block_reordering_probability_zero_is_full_image_noop",
                "test_macho_x86_block_reordering_partial_write_restores_full_image",
                "test_macho_x86_block_reordering_validation_rejection_restores_full_image",
            ),
        },
        "Mach-O x86 InstructionSubstitution": {
            "file": "tests/integration/test_macho_x86_instruction_substitution.py",
            "report": "macho-x86-instruction-substitution-emulator.xml",
            "cases": (
                "test_macho_x86_instruction_substitution_mutates_one_object_instruction",
                "test_macho_x86_instruction_substitution_probability_zero_preserves_full_object",
                "test_macho_x86_instruction_substitution_rejects_unassemblable_candidate_without_writes",
                "test_macho_x86_instruction_substitution_partial_write_restores_full_object",
                "test_macho_x86_instruction_substitution_validator_rejection_restores_full_object",
            ),
        },
        "PE ARMNT Thumb DeadCodeInjection": {
            "file": "tests/integration/test_pe_arm32_dead_code_injection.py",
            "report": "pe-armnt-thumb-dead-code-injection-emulator.xml",
            "cases": (
                "test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop",
                "test_pe_arm32_dead_code_probability_zero_preserves_full_image",
                "test_pe_arm32_dead_code_rejects_non_nop_padding_without_writes",
                "test_pe_arm32_dead_code_partial_write_restores_full_image",
                "test_pe_arm32_dead_code_validator_rejection_restores_full_image",
                "test_pe_arm32_dead_code_validator_exception_restores_full_image",
            ),
        },
    }

    expect(job["runs-on"] == "ubuntu-24.04" and job["timeout-minutes"] == _BOUNDED_DEAD_CODE_EXPANSION_TIMEOUT_MINUTES)
    expect("unicorn lief" in " ".join(step.get("run", "") for step in steps))
    for profile, evidence in profiles.items():
        smoke = next(
            step for step in steps if step["name"] == evidence.get("run_step", f"Run {profile} emulator cases")
        )
        gate = next(step for step in steps if step["name"] == f"Require complete {profile} JUnit evidence")
        upload = next(
            step for step in steps if step["name"] == evidence.get("upload_step", f"Upload {profile} emulator evidence")
        )
        expect(
            evidence["file"] in smoke["run"]
            and f'--junitxml="${{RUNNER_TEMP}}/{evidence["report"]}"' in smoke["run"]
            and gate["if"] == "always()"
            and (
                all(case in gate["run"] for case in evidence["cases"])
                or (
                    evidence.get("profile")
                    and "scripts/validate_junit_evidence.py" in gate["run"]
                    and f"--profile {evidence['profile']}" in gate["run"]
                )
            )
            and ("len(cases) != len(required)" in gate["run"] or "scripts/validate_junit_evidence.py" in gate["run"])
            and (
                all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
                or "scripts/validate_junit_evidence.py" in gate["run"]
            )
            and upload["if"] == "always()"
            and upload["with"]["path"] == f"${{{{ runner.temp }}}}/{evidence['report']}"
            and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS,
            profile,
        )


def test_elf_aarch64_function_outlining_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-function-outlining-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 FunctionOutlining emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete ELF AArch64 FunctionOutlining emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 FunctionOutlining emulator evidence")
    required_cases = (
        "test_elf_aarch64_function_outlining_preserves_full_emulated_state",
        "test_elf_aarch64_function_outlining_rejects_non_et_exec_without_writes",
        "test_elf_aarch64_function_outlining_probability_zero_is_full_image_noop",
        "test_elf_aarch64_function_outlining_restores_partial_entry_write",
        "test_elf_aarch64_function_outlining_validator_rejection_restores_full_image",
        "test_elf_aarch64_function_outlining_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_FUNCTION_OUTLINING_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-function-outlining-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-function-outlining-emulator.xml"
        and upload["with"]["retention-days"] == _ELF_AARCH64_FUNCTION_OUTLINING_ARTIFACT_RETENTION_DAYS
    )


def test_cross_format_function_outlining_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-function-outlining-emulator"]
    steps = job["steps"]
    install = next(step for step in steps if step["name"] == "Install project and test dependencies")
    smoke = next(step for step in steps if step["name"] == "Run cross-format FunctionOutlining emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete cross-format FunctionOutlining emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload cross-format FunctionOutlining emulator evidence")
    required_cases = (
        "test_macho_x86_function_outlining_preserves_emulated_observables",
        "test_macho_x86_function_outlining_probability_zero_is_full_image_noop",
        "test_macho_x86_function_outlining_partial_write_restores_full_image",
        "test_macho_x86_function_outlining_validation_rejection_restores_full_image",
        "test_macho_x86_function_outlining_validation_exception_restores_full_image",
        "test_pe_arm64_function_outlining_preserves_emulated_state",
        "test_pe_arm64_function_outlining_rejects_relocations_without_writes",
        "test_pe_arm64_function_outlining_probability_zero_is_full_image_noop",
        "test_pe_arm64_function_outlining_partial_write_restores_full_image",
        "test_pe_arm64_function_outlining_validator_rejection_restores_full_image",
        "test_pe_arm64_function_outlining_validator_exception_restores_full_image",
        "test_pe_arm64_function_outlining_rejects_unwind_sections_without_writes",
        "test_pe_arm64_function_outlining_rejects_interior_xrefs_without_writes",
        "test_macho_arm64_function_outlining_preserves_emulated_state",
        "test_macho_arm64_function_outlining_rejects_relocations_without_writes",
        "test_macho_arm64_function_outlining_rejects_unwind_sections_without_writes",
        "test_macho_arm64_function_outlining_rejects_referenced_cave_without_writes",
        "test_macho_arm64_function_outlining_probability_zero_is_full_image_noop",
        "test_macho_arm64_function_outlining_restores_partial_entry_write",
        "test_macho_arm64_function_outlining_validator_rejection_restores_full_image",
        "test_macho_arm64_function_outlining_validator_exception_restores_full_image",
    )

    expect(
        "lief" in install["run"].split()
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/function-outlining-cross-format-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/function-outlining-cross-format-emulator.xml"
        and upload["with"]["retention-days"] == _CROSS_FORMAT_FUNCTION_OUTLINING_ARTIFACT_RETENTION_DAYS
    )


def test_elf_arm32_api_hashing_checks_exact_plt_to_jump_slot_target() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["integration-tests"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF ARM32 A32 APIHashing emulator evidence cases")
    gate = next(step for step in steps if step["name"] == "Require complete ELF ARM32 A32 APIHashing emulator evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 APIHashing emulator evidence")
    case = "test_elf_arm32_rejects_plt_entry_that_targets_a_different_got_slot"

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "tests/integration/test_api_hashing_elf_arm32_a32.py" in smoke["run"]
        and case in gate["run"]
        and gate["if"] == "always()"
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-api-hashing.xml"
    )


def test_pe_arm64_short_jump_evidence_runs_on_native_arm64_windows() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native ARM64 PE NOP smoke")
    gate = next(step for step in steps if step["name"] == "Require native ARM64 PE mutation cases")
    selected_cases = (
        "test_pe_arm64_short_jump_patching_preserves_native_result",
        "test_pe_arm64_short_jump_patching_probability_zero_is_full_image_noop",
        "test_pe_arm64_short_jump_patching_partial_write_restores_full_image",
        "test_pe_arm64_short_jump_patching_validator_rejection_restores_full_image",
    )
    required_cases = (
        "test_pe_arm64_short_jump_patching_preserves_native_result[zero]",
        "test_pe_arm64_short_jump_patching_preserves_native_result[one]",
        "test_pe_arm64_short_jump_patching_preserves_native_result[bit3]",
        "test_pe_arm64_short_jump_patching_preserves_native_result[bits3and4]",
        *selected_cases[1:],
    )
    gate_script = (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(encoding="utf-8")

    expect(
        job["runs-on"] == "windows-11-arm"
        and smoke["env"].get("R2MORPH_EXPECT_PE_ARM64_NATIVE") == "1"
        and smoke["env"].get("R2MORPH_RUNNER_ARCH") == "${{ runner.arch }}"
        and gate["run"] == '& ".github/scripts/require_native_arm64_pe_cases.ps1"'
        and all(case in smoke["run"] for case in selected_cases)
        and f"if ($cases.Count -ne {_WINDOWS_ARM64_PE_CASE_COUNT})" in gate_script
        and all(case in gate_script for case in required_cases)
        and "//failure|//error|//skipped" in gate_script
    )


def test_pe_arm64_instruction_expansion_and_dead_code_have_native_transactional_gates() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    smoke = next(step for step in job["steps"] if step["name"] == "Run native ARM64 PE NOP smoke")
    gate = next(step for step in job["steps"] if step["name"] == "Require native ARM64 PE mutation cases")
    cases = (
        "test_pe_arm64_instruction_expansion_preserves_native_exit_code",
        "test_pe_arm64_instruction_expansion_probability_zero_is_full_image_noop",
        "test_pe_arm64_instruction_expansion_validation_rejection_restores_full_image",
        "test_pe_arm64_instruction_expansion_partial_write_restores_full_image",
        "test_pe_arm64_dead_code_injection_preserves_native_exit_code",
        "test_pe_arm64_dead_code_injection_probability_zero_is_full_image_noop",
        "test_pe_arm64_dead_code_injection_validation_rejection_restores_full_image",
        "test_pe_arm64_dead_code_injection_partial_write_restores_full_image",
    )
    gate_script = (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(encoding="utf-8")
    expect(
        job["runs-on"] == "windows-11-arm"
        and all(case in smoke["run"] for case in cases)
        and "test_control_flow_flattening_macho_arm32_a32.py" not in smoke["run"]
        and gate["run"] == '& ".github/scripts/require_native_arm64_pe_cases.ps1"'
        and all(f'"{case}"' in gate_script for case in cases)
        and f"if ($cases.Count -ne {_WINDOWS_ARM64_PE_CASE_COUNT})" in gate_script
    )


def test_pe_arm64_block_reordering_has_native_transactional_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    smoke = next(step for step in job["steps"] if step["name"] == "Run native ARM64 PE NOP smoke")
    gate = next(step for step in job["steps"] if step["name"] == "Require native ARM64 PE mutation cases")
    cases = (
        "test_pe_arm64_block_reordering_preserves_full_observables",
        "test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation",
        "test_pe_arm64_block_reordering_preserves_native_process_result",
        "test_pe_arm64_block_reordering_probability_zero_is_full_image_noop",
        "test_pe_arm64_block_reordering_validation_rejection_restores_full_image",
        "test_pe_arm64_block_reordering_partial_write_restores_full_image",
        "test_pe_arm64_block_reordering_incomplete_successful_write_restores_full_image",
        "test_pe_arm64_block_reordering_unrecoverable_partial_write_raises",
    )
    gate_script = (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(encoding="utf-8")
    expect(
        job["runs-on"] == "windows-11-arm"
        and all(case in smoke["run"] for case in cases)
        and gate["run"] == '& ".github/scripts/require_native_arm64_pe_cases.ps1"'
        and all(f'"{case}"' in gate_script for case in cases)
        and f"if ($cases.Count -ne {_WINDOWS_ARM64_PE_CASE_COUNT})" in gate_script
    )


def test_ubuntu_ci_dependency_audit_allows_network_latency_without_skipping_audit() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    expect("run: pip-audit --timeout 60" in workflow)


def test_ci_runs_unit_suite_on_non_linux_and_non_312_targets() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    cross_platform_step = workflow.split("- name: Run cross-platform unit tests", 1)[1].split(
        "- name: Install build backend for cross-platform wheel smoke", 1
    )[0]

    expect(
        "if: ${{ success() && (runner.os != 'Linux' || matrix.python-version != '3.12') }}" in cross_platform_step
        and 'python -W error -m pytest -v tests/unit -m "not slow" --no-cov --tb=short' in cross_platform_step
        and '--junitxml="${{ runner.temp }}/cross-platform-unit-${{ matrix.python-version }}.xml"'
        in cross_platform_step
    )


def test_native_macho_x86_64_nop_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    host = next(step for step in steps if step["name"] == "Verify native macOS x86-64 host for NOP evidence")
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O NOP cases")
    gate = next(step for step in steps if step["name"] == "Require complete native x86-64 Mach-O NOP JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O NOP evidence")
    required_cases = (
        "test_x86_nop_insertion_preserves_native_exit_code",
        "test_x86_nop_insertion_probability_zero_is_a_byte_noop",
        "test_x86_nop_insertion_validation_rejection_restores_full_image",
        "test_x86_nop_insertion_validator_exception_restores_full_image",
        "test_x86_nop_insertion_restores_partial_write",
        "test_x86_nop_insertion_restores_failed_instruction_readback",
    )
    host_condition = (
        "always() && matrix.os == 'macos-15-intel' && matrix.python-version == '3.12' && "
        "steps.macos_system_dependencies.outcome == 'success' && "
        "steps.install_radare2_unix.outcome == 'success' && "
        "steps.install_python_dependencies.outcome == 'success'"
    )
    gate_condition = (
        "always() && matrix.os == 'macos-15-intel' && matrix.python-version == '3.12' && "
        "steps.verify_native_macho_x86_64.outcome == 'success'"
    )

    expect(
        host["id"] == "verify_native_macho_x86_64"
        and host["if"] == host_condition
        and 'platform.machine().lower() not in {"x86_64", "amd64"}' in host["run"]
        and smoke["if"] == gate_condition
        and smoke["timeout-minutes"] == _MACHO_X86_64_NOP_STEP_TIMEOUT_MINUTES
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-nop-native.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == gate_condition
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == gate_condition
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-nop-native.xml"
    )


def test_windows_cross_platform_unit_tests_publish_junit_report() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    report_step = next(step for step in steps if step["name"] == "Upload cross-platform unit test report")

    expect(
        report_step["if"] == "always() && runner.os == 'Windows'"
        and report_step["with"]["path"] == "${{ runner.temp }}/cross-platform-unit-${{ matrix.python-version }}.xml"
        and report_step["with"]["retention-days"] == _WINDOWS_TEST_REPORT_RETENTION_DAYS
    )


def test_windows_ci_runs_native_pe_preview_smoke_with_both_mingw_targets() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    compiler_setup = next(
        step for step in steps if step["name"] == "Install MinGW compilers for native PE mutation smoke"
    )
    expose_compilers = next(
        step for step in steps if step["name"] == "Expose MinGW compilers for native PE mutation smoke"
    )
    smoke_steps = {
        step["id"]: step
        for step in steps
        if step.get("id")
        in {
            "pe-dead-code-injection-x86-64",
            "pe-dead-code-injection-x86",
            "pe-constant-unfolding-x86-64",
            "pe-constant-unfolding-x86",
            "pe-short-jump-x86-cells",
            "pe-block-reordering-x86",
            "pe-block-reordering-x86-64",
            "pe-stackstrings-x86",
            "pe-anti-disassembly-x86",
            "pe-anti-disassembly-x86-64",
            "pe-data-flow-mutation-x86-64",
            "pe-data-flow-mutation-x86",
            "pe-data-flow-mutation-arm64",
            "pe-arm64-parity-previews",
            "pe-code-mobility-x86-64",
            "pe-code-mobility-x86",
            "pe-function-outlining-x86",
            "pe-function-outlining-x86-64",
            "pe-opaque-predicates-x86",
            "pe-opaque-predicates-x86-64",
            "pe-control-flow-flattening-x86",
            "pe-control-flow-flattening-x86-64",
            "pe-polymorphic-engine-x86-64",
            "pe-polymorphic-engine-x86",
            "pe-api-hashing-x86-64",
            "pe-api-hashing-x86",
            "pe-instruction-substitution-x86",
            "pe-instruction-substitution-x86-64",
            "pe-instruction-expansion-x86-64",
            "pe-instruction-expansion-x86",
            "pe-register-substitution-x86",
            "pe-import-obfuscation-x86-64",
            "pe-import-obfuscation-x86",
            "pe-self-modifying-code-x86",
            "pe-self-modifying-code-x86-64",
        }
    }
    require_all = next(step for step in steps if step["name"] == "Require all native PE preview cases")
    report = next(step for step in steps if step["name"] == "Upload native PE mutation smoke report")
    unit_suite = next(step for step in steps if step["name"] == "Run cross-platform unit tests")
    unit_report = next(step for step in steps if step["name"] == "Upload cross-platform unit test report")
    cases = {
        "pe-dead-code-injection-x86-64": "test_pe_x86_64_dead_code_injection_replaces_padding_and_preserves_output",
        "pe-dead-code-injection-x86": "test_pe_x86_dead_code_injection_replaces_padding_and_preserves_output",
        "pe-constant-unfolding-x86-64": "test_pe_x86_64_constant_unfolding_matches_native_outputs_across_values",
        "pe-constant-unfolding-x86": "test_pe_x86_constant_unfolding_matches_native_outputs_across_values",
        "pe-short-jump-x86-cells": "test_short_jump_patching_pe_x86_preserves_flags",
        "pe-block-reordering-x86": "test_pe_x86_block_reordering_preserves_native_observables",
        "pe-block-reordering-x86-64": "test_pe_x86_64_block_reordering_preserves_native_observables",
        "pe-stackstrings-x86": "test_stack_strings_pe_x86_preserves_native_result",
        "pe-anti-disassembly-x86": "test_anti_disassembly_pe_x86_preserves_native_result",
        "pe-anti-disassembly-x86-64": "test_anti_disassembly_pe_x86_64_preserves_native_result",
        "pe-data-flow-mutation-x86-64": "test_data_flow_mutation_pe_x86_64_preserves_native_observables",
        "pe-data-flow-mutation-x86": "test_data_flow_mutation_pe_x86_preserves_native_observables",
        "pe-data-flow-mutation-arm64": "test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "pe-arm64-parity-previews": "test_pe_arm64_control_flow_flattening_preserves_function_semantics",
        "pe-code-mobility-x86-64": "test_code_mobility_pe_x86_64_preserves_native_observables",
        "pe-code-mobility-x86": "test_code_mobility_pe_x86_preserves_native_observables",
        "pe-function-outlining-x86": "test_function_outlining_pe_x86_preserves_native_observables",
        "pe-function-outlining-x86-64": "test_function_outlining_pe_x86_64_preserves_native_observables",
        "pe-opaque-predicates-x86": "test_opaque_predicates_pe_x86_preserves_native_observables",
        "pe-opaque-predicates-x86-64": "test_opaque_predicates_pe_x86_64_preserves_native_observables",
        "pe-control-flow-flattening-x86": "test_control_flow_flattening_pe_x86_preserves_native_observables",
        "pe-control-flow-flattening-x86-64": "test_control_flow_flattening_pe_x86_64_preserves_native_observables",
        "pe-polymorphic-engine-x86-64": "test_polymorphic_engine_pe_x86_64_preserves_native_execution",
        "pe-polymorphic-engine-x86": "test_polymorphic_engine_pe_x86_preserves_native_execution",
        "pe-api-hashing-x86-64": "test_api_hashing_pe_x86_64_preserves_native_execution",
        "pe-api-hashing-x86": "test_api_hashing_pe_x86_preserves_native_execution",
        "pe-instruction-substitution-x86": "test_pe_x86_substitution_preserves_live_carry_and_optimized_outputs",
        "pe-instruction-substitution-x86-64": "test_pe_x86_64_substitution_preserves_live_carry_and_optimized_outputs",
        "pe-instruction-expansion-x86-64": "test_pe_x86_64_instruction_expansion_preserves_native_output",
        "pe-instruction-expansion-x86": "test_pe_x86_instruction_expansion_preserves_native_output",
        "pe-register-substitution-x86": (
            "test_pe_x86_register_substitution_preserves_carry_branch_and_optimized_output"
        ),
        "pe-import-obfuscation-x86-64": "test_import_obfuscation_pe_x86_64_preserves_native_output",
        "pe-import-obfuscation-x86": "test_import_obfuscation_pe_x86_preserves_native_output",
        "pe-self-modifying-code-x86": "test_pe_x86_self_modifying_code_preserves_native_result",
        "pe-self-modifying-code-x86-64": "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
    }
    outcomes = {
        "DEAD_CODE_INJECTION_X86_64_OUTCOME": "${{ steps.pe-dead-code-injection-x86-64.outcome }}",
        "DEAD_CODE_INJECTION_X86_OUTCOME": "${{ steps.pe-dead-code-injection-x86.outcome }}",
        "CONSTANT_UNFOLDING_X86_64_OUTCOME": "${{ steps.pe-constant-unfolding-x86-64.outcome }}",
        "CONSTANT_UNFOLDING_X86_OUTCOME": "${{ steps.pe-constant-unfolding-x86.outcome }}",
        "SHORT_JUMP_PE_X86_CELLS_OUTCOME": "${{ steps.pe-short-jump-x86-cells.outcome }}",
        "BLOCK_REORDERING_X86_OUTCOME": "${{ steps.pe-block-reordering-x86.outcome }}",
        "BLOCK_REORDERING_X86_64_OUTCOME": "${{ steps.pe-block-reordering-x86-64.outcome }}",
        "STACKSTRINGS_OUTCOME": "${{ steps.pe-stackstrings-x86.outcome }}",
        "ANTI_DISASSEMBLY_X86_OUTCOME": "${{ steps.pe-anti-disassembly-x86.outcome }}",
        "ANTI_DISASSEMBLY_X86_64_OUTCOME": "${{ steps.pe-anti-disassembly-x86-64.outcome }}",
        "DATA_FLOW_MUTATION_X86_64_OUTCOME": "${{ steps.pe-data-flow-mutation-x86-64.outcome }}",
        "DATA_FLOW_MUTATION_X86_OUTCOME": "${{ steps.pe-data-flow-mutation-x86.outcome }}",
        "DATA_FLOW_MUTATION_ARM64_OUTCOME": "${{ steps.pe-data-flow-mutation-arm64.outcome }}",
        "PE_ARM64_PARITY_PREVIEWS_OUTCOME": "${{ steps.pe-arm64-parity-previews.outcome }}",
        "CODE_MOBILITY_X86_64_OUTCOME": "${{ steps.pe-code-mobility-x86-64.outcome }}",
        "CODE_MOBILITY_X86_OUTCOME": "${{ steps.pe-code-mobility-x86.outcome }}",
        "CODE_MOBILITY_X86_TRANSACTIONAL_OUTCOME": "${{ steps.pe-code-mobility-x86-transactional.outcome }}",
        "FUNCTION_OUTLINING_X86_OUTCOME": "${{ steps.pe-function-outlining-x86.outcome }}",
        "FUNCTION_OUTLINING_X86_64_OUTCOME": "${{ steps.pe-function-outlining-x86-64.outcome }}",
        "OPAQUE_PREDICATES_X86_OUTCOME": "${{ steps.pe-opaque-predicates-x86.outcome }}",
        "OPAQUE_PREDICATES_X86_64_OUTCOME": "${{ steps.pe-opaque-predicates-x86-64.outcome }}",
        "CONTROL_FLOW_FLATTENING_X86_OUTCOME": "${{ steps.pe-control-flow-flattening-x86.outcome }}",
        "CONTROL_FLOW_FLATTENING_X86_64_OUTCOME": "${{ steps.pe-control-flow-flattening-x86-64.outcome }}",
        "POLYMORPHIC_ENGINE_X86_64_OUTCOME": "${{ steps.pe-polymorphic-engine-x86-64.outcome }}",
        "POLYMORPHIC_ENGINE_X86_OUTCOME": "${{ steps.pe-polymorphic-engine-x86.outcome }}",
        "API_HASHING_X86_64_OUTCOME": "${{ steps.pe-api-hashing-x86-64.outcome }}",
        "API_HASHING_X86_OUTCOME": "${{ steps.pe-api-hashing-x86.outcome }}",
        "INSTRUCTION_SUBSTITUTION_X86_OUTCOME": "${{ steps.pe-instruction-substitution-x86.outcome }}",
        "INSTRUCTION_SUBSTITUTION_X86_64_OUTCOME": "${{ steps.pe-instruction-substitution-x86-64.outcome }}",
        "INSTRUCTION_EXPANSION_X86_64_OUTCOME": "${{ steps.pe-instruction-expansion-x86-64.outcome }}",
        "INSTRUCTION_EXPANSION_X86_OUTCOME": "${{ steps.pe-instruction-expansion-x86.outcome }}",
        "REGISTER_SUBSTITUTION_X86_OUTCOME": "${{ steps.pe-register-substitution-x86.outcome }}",
        "IMPORT_OBFUSCATION_X86_64_OUTCOME": "${{ steps.pe-import-obfuscation-x86-64.outcome }}",
        "IMPORT_OBFUSCATION_X86_OUTCOME": "${{ steps.pe-import-obfuscation-x86.outcome }}",
        "SELF_MODIFYING_CODE_X86_OUTCOME": "${{ steps.pe-self-modifying-code-x86.outcome }}",
        "SELF_MODIFYING_CODE_X86_64_OUTCOME": "${{ steps.pe-self-modifying-code-x86-64.outcome }}",
        "SELF_MODIFYING_CODE_X86_64_EVIDENCE_OUTCOME": "${{ steps.pe-self-modifying-code-x86-64-evidence.outcome }}",
    }
    smoke_conditions = {
        "pe-dead-code-injection-x86-64": ("always() && runner.os == 'Windows' && matrix.python-version == '3.12'"),
        "pe-dead-code-injection-x86": ("always() && runner.os == 'Windows' && matrix.python-version == '3.12'"),
        "pe-constant-unfolding-x86-64": ("always() && runner.os == 'Windows' && matrix.python-version == '3.12'"),
        "pe-constant-unfolding-x86": ("always() && runner.os == 'Windows' && matrix.python-version == '3.12'"),
        "pe-short-jump-x86-cells": ("always() && runner.os == 'Windows' && matrix.python-version == '3.12'"),
        "pe-block-reordering-x86": (
            "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        ),
        "pe-block-reordering-x86-64": (
            "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        ),
        "pe-stackstrings-x86": compiler_setup["if"],
        "pe-anti-disassembly-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        ),
        "pe-anti-disassembly-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        ),
        "pe-data-flow-mutation-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        ),
        "pe-data-flow-mutation-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        ),
        "pe-data-flow-mutation-arm64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        ),
        "pe-arm64-parity-previews": "always() && runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-code-mobility-x86-64": "runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-code-mobility-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-code-mobility-x86-64.outcome == 'success'"
        ),
        "pe-function-outlining-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-code-mobility-x86.outcome == 'success'"
        ),
        "pe-function-outlining-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-function-outlining-x86.outcome == 'success'"
        ),
        "pe-opaque-predicates-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-function-outlining-x86-64.outcome == 'success'"
        ),
        "pe-opaque-predicates-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-opaque-predicates-x86.outcome == 'success'"
        ),
        "pe-control-flow-flattening-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-opaque-predicates-x86-64.outcome == 'success'"
        ),
        "pe-control-flow-flattening-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-control-flow-flattening-x86.outcome == 'success'"
        ),
        "pe-polymorphic-engine-x86-64": "runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-polymorphic-engine-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-polymorphic-engine-x86-64.outcome == 'success'"
        ),
        "pe-api-hashing-x86-64": "runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-api-hashing-x86": "always() && runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-instruction-substitution-x86": (
            "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        ),
        "pe-instruction-substitution-x86-64": "always() && runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-instruction-expansion-x86-64": "always() && runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-instruction-expansion-x86": (
            "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        ),
        "pe-register-substitution-x86": (
            "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        ),
        "pe-import-obfuscation-x86-64": "runner.os == 'Windows' && matrix.python-version == '3.12'",
        "pe-import-obfuscation-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-import-obfuscation-x86-64.outcome == 'success'"
        ),
        "pe-self-modifying-code-x86": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-import-obfuscation-x86.outcome == 'success'"
        ),
        "pe-self-modifying-code-x86-64": (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-self-modifying-code-x86.outcome == 'success'"
        ),
    }

    expect(
        compiler_setup["if"] == "runner.os == 'Windows' && matrix.python-version == '3.12'"
        and steps.index(compiler_setup) < steps.index(smoke_steps["pe-stackstrings-x86"])
        and steps.index(report) < steps.index(unit_suite) < steps.index(require_all)
        and unit_suite["if"] == "${{ success() && (runner.os != 'Linux' || matrix.python-version != '3.12') }}"
        and unit_report["if"] == "always() && runner.os == 'Windows'"
        and compiler_setup["with"]["msystem"] == "MINGW32"
        and set(compiler_setup["with"]["install"].split()) == {"mingw-w64-i686-gcc", "mingw-w64-x86_64-gcc"}
        and "Add-Content -Path $env:GITHUB_PATH -Value $compilerPath" in expose_compilers["run"]
        and "i686-w64-mingw32-gcc.exe" in expose_compilers["run"]
        and "x86_64-w64-mingw32-gcc.exe" in expose_compilers["run"]
        and set(smoke_steps) == set(cases)
        and all(
            smoke_steps[step_id]["if"] == smoke_conditions[step_id]
            and smoke_steps[step_id]["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
            and smoke_steps[step_id]["continue-on-error"] is True
            and "pytest -s -vv" in smoke_steps[step_id]["run"]
            and "-o faulthandler_timeout=60" in smoke_steps[step_id]["run"]
            and case in smoke_steps[step_id]["run"]
            for step_id, case in cases.items()
        )
        and "test_api_hashing_pe_x86_64_resolves_kernel32_exports" in smoke_steps["pe-api-hashing-x86-64"]["run"]
        and all(
            case in smoke_steps["pe-self-modifying-code-x86-64"]["run"]
            for case in (
                "test_pe_x64_self_modifying_code_probability_zero_is_a_byte_noop",
                "test_pe_x64_self_modifying_code_partial_write_restores_full_image",
            )
        )
        and all(
            case in smoke_steps["pe-arm64-parity-previews"]["run"]
            for case in (
                "test_pe_arm64_control_flow_flattening_preserves_function_semantics",
                "test_pe_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
                "test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result",
                "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
                "test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics",
                "test_pe_arm64_block_reordering_preserves_full_observables",
                "test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation",
            )
        )
        and '-k "not test_pe_arm64_anti_disassembly_preserves_native_process_result"'
        in smoke_steps["pe-arm64-parity-previews"]["run"]
        and require_all["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and require_all["env"] == outcomes
        and all(require_all["run"].count(f"$env:{name}") == 1 for name in outcomes)
        and all(
            require_all["run"].split("$outcomes = @(", 1)[1].split(")", 1)[0].count(f"$env:{name}") == 1
            for name in outcomes
        )
        and "$failures = @($outcomes | Where-Object { $_ -ne 'success' })" in require_all["run"]
        and report["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and report["with"]["path"] == "${{ runner.temp }}/windows-pe-*.xml"
        and report["with"]["retention-days"] == _WINDOWS_TEST_REPORT_RETENTION_DAYS
    )


def test_pe_arm64_native_process_cases_run_only_on_native_windows_arm64() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    parity_steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    parity = next(step for step in parity_steps if step.get("id") == "pe-arm64-parity-previews")
    native_job = workflow["jobs"]["windows-arm64-pe-nop-smoke"]
    native_smoke = next(step for step in native_job["steps"] if step["name"] == "Run native ARM64 PE NOP smoke")
    native_gate = next(step for step in native_job["steps"] if step["name"] == "Require native ARM64 PE mutation cases")
    native_process_cases = (
        "test_pe_arm64_opaque_predicates_preserve_native_process_result",
        "test_pe_arm64_anti_disassembly_preserves_native_process_result",
    )
    native_gate_script = (_ROOT / ".github" / "scripts" / "require_native_arm64_pe_cases.ps1").read_text(
        encoding="utf-8"
    )

    expect(
        '-k "not test_pe_arm64_anti_disassembly_preserves_native_process_result"' in parity["run"]
        and native_job["runs-on"] == "windows-11-arm"
        and native_smoke["env"].get("R2MORPH_EXPECT_PE_ARM64_NATIVE") == "1"
        and native_gate["run"] == '& ".github/scripts/require_native_arm64_pe_cases.ps1"'
        and all(case in native_smoke["run"] and case in native_gate_script for case in native_process_cases)
    )


def test_pe_arm64_control_flow_flattening_requires_validator_exception_rollback_case() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(
        step for step in steps if step["name"] == "Run PE ARM64 ControlFlowFlattening transaction cases (Unicorn)"
    )
    gate = next(
        step for step in steps if step["name"] == "Require complete PE ARM64 ControlFlowFlattening JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload PE ARM64 ControlFlowFlattening evidence")
    case = "test_pe_arm64_control_flow_flattening_validator_exception_restores_full_image"

    expect(
        case in smoke["run"]
        and smoke["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and case in gate["run"]
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(
            token in gate["run"] for token in ('case.find("failure")', 'case.find("error")', 'case.find("skipped")')
        )
        and upload["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-control-flow-flattening-arm64.xml"
    )


def test_native_windows_pe_x86_64_instruction_substitution_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-instruction-substitution-x86-64")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86-64 InstructionSubstitution JUnit evidence"
    )
    required_cases = (
        "test_pe_x86_64_substitution_preserves_live_carry_and_optimized_outputs",
        "test_pe_x86_64_substitution_probability_zero_is_byte_noop",
        "test_pe_x86_64_substitution_validation_rejection_rolls_back_full_image",
        "test_pe_x86_64_substitution_partial_write_restores_native_image",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-instruction-substitution-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
    )


def test_native_windows_pe_x86_64_instruction_expansion_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-instruction-expansion-x86-64")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86-64 InstructionExpansion JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 InstructionExpansion evidence")
    required_cases = (
        "test_pe_x86_64_instruction_expansion_preserves_native_output",
        "test_pe_x86_64_instruction_expansion_probability_zero_is_byte_noop",
        "test_pe_x86_64_instruction_expansion_validation_rejection_rolls_back_full_image",
        "test_pe_x86_64_instruction_expansion_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-instruction-expansion-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-instruction-expansion-x86-64.xml"
    )


def test_native_windows_pe_x86_64_block_reordering_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-block-reordering-x86-64")
    gate = next(step for step in steps if step["name"] == "Require native PE x86-64 BlockReordering JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 BlockReordering evidence")
    required_cases = (
        "test_pe_x86_64_block_reordering_preserves_native_observables",
        "test_pe_x86_64_block_reordering_probability_zero_is_byte_noop",
        "test_pe_x86_64_block_reordering_partial_write_restores_full_image",
        "test_pe_x86_64_block_reordering_write_exception_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-block-reordering-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-block-reordering-x86-64.xml"
    )


def test_native_windows_pe_x86_block_reordering_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-block-reordering-x86")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 BlockReordering JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 BlockReordering evidence")
    required_cases = (
        "test_pe_x86_block_reordering_preserves_native_observables",
        "test_pe_x86_block_reordering_probability_zero_is_byte_noop",
        "test_pe_x86_block_reordering_partial_write_restores_full_image",
        "test_pe_x86_block_reordering_write_exception_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-block-reordering-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-block-reordering-x86.xml"
    )


def test_native_windows_pe_x86_64_dead_code_injection_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-dead-code-injection-x86-64")
    gate = next(step for step in steps if step["name"] == "Require native PE x86-64 DeadCodeInjection JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 DeadCodeInjection evidence")
    required_cases = (
        "test_pe_x86_64_dead_code_injection_replaces_padding_and_preserves_output",
        "test_pe_x86_64_dead_code_injection_probability_zero_is_byte_noop",
        "test_pe_x86_64_dead_code_injection_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-dead-code-injection-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-dead-code-injection-x86-64.xml"
    )


def test_native_windows_pe_x86_64_constant_unfolding_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-constant-unfolding-x86-64")
    gate = next(step for step in steps if step["name"] == "Require native PE x86-64 ConstantUnfolding JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 ConstantUnfolding evidence")
    required_cases = (
        "test_pe_x86_64_constant_unfolding_matches_native_outputs_across_values",
        "test_pe_x86_64_constant_unfolding_probability_zero_preserves_full_image",
        "test_pe_x86_64_constant_unfolding_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-constant-unfolding-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-constant-unfolding-x86-64.xml"
    )


def test_native_windows_pe_x86_dead_code_injection_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-dead-code-injection-x86")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 DeadCodeInjection JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 DeadCodeInjection evidence")
    required_cases = (
        "test_pe_x86_dead_code_injection_replaces_padding_and_preserves_output",
        "test_pe_x86_dead_code_injection_probability_zero_is_byte_noop",
        "test_pe_x86_dead_code_injection_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-dead-code-injection-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-dead-code-injection-x86.xml"
    )


def test_native_windows_pe_x86_constant_unfolding_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-constant-unfolding-x86")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 ConstantUnfolding JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 ConstantUnfolding evidence")
    required_cases = (
        "test_pe_x86_constant_unfolding_matches_native_outputs_across_values",
        "test_pe_x86_constant_unfolding_probability_zero_preserves_full_image",
        "test_pe_x86_constant_unfolding_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-constant-unfolding-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-constant-unfolding-x86.xml"
    )


def test_native_windows_pe_short_jump_cells_require_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-short-jump-x86-cells")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86 and x86-64 ShortJumpPatching JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE ShortJumpPatching evidence")
    required_cases = (
        "test_short_jump_patching_pe_x86_preserves_flags",
        "test_short_jump_patching_pe_x86_64_preserves_flags",
        "test_pe_short_jump_patching_probability_zero_is_full_image_noop[x86]",
        "test_pe_short_jump_patching_probability_zero_is_full_image_noop[x86-64]",
        "test_pe_short_jump_patching_partial_write_restores_full_image[x86]",
        "test_pe_short_jump_patching_partial_write_restores_full_image[x86-64]",
    )
    windows_scope = "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-short-jump-x86-cells.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-short-jump-x86-cells.xml"
    )


def test_native_windows_pe_x86_instruction_expansion_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-instruction-expansion-x86")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 InstructionExpansion JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 InstructionExpansion evidence")
    required_cases = (
        "test_pe_x86_instruction_expansion_preserves_native_output",
        "test_pe_x86_instruction_expansion_probability_zero_is_byte_noop",
        "test_pe_x86_instruction_expansion_validation_rejection_rolls_back_full_image",
        "test_pe_x86_instruction_expansion_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-instruction-expansion-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-instruction-expansion-x86.xml"
    )


def test_native_windows_pe_x86_instruction_substitution_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-instruction-substitution-x86")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86 InstructionSubstitution JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 InstructionSubstitution evidence")
    required_cases = (
        "test_pe_x86_substitution_preserves_live_carry_and_optimized_outputs",
        "test_pe_x86_substitution_probability_zero_is_byte_noop",
        "test_pe_x86_substitution_validation_rejection_rolls_back_full_image",
        "test_pe_x86_substitution_partial_write_restores_native_image",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-instruction-substitution-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-instruction-substitution-x86.xml"
    )


def test_native_windows_pe_x86_register_substitution_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-register-substitution-x86")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 RegisterSubstitution JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 RegisterSubstitution evidence")
    required_cases = (
        "test_pe_x86_register_substitution_preserves_carry_branch_and_optimized_output",
        "test_pe_x86_register_substitution_probability_zero_is_byte_noop",
        "test_pe_x86_register_substitution_validation_rejection_rolls_back_full_image",
        "test_pe_x86_register_substitution_partial_write_restores_full_image",
    )
    windows_scope = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-register-substitution-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-register-substitution-x86.xml"
    )


def test_native_windows_pe_x86_64_register_substitution_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-register-substitution-x86-64")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86-64 RegisterSubstitution JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 RegisterSubstitution evidence")
    required_cases = (
        "test_pe_x86_64_register_substitution_preserves_live_flags_and_optimized_output",
        "test_pe_x86_64_register_substitution_probability_zero_is_byte_noop",
        "test_pe_x86_64_register_substitution_validation_rejection_rolls_back_full_image",
        "test_pe_x86_64_register_substitution_write_failure_restores_full_image",
    )

    expect(
        smoke["if"] == "runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-register-substitution-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and gate["shell"] == "bash"
        and ".//failure" in gate["run"]
        and ".//error" in gate["run"]
        and ".//skipped" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-register-substitution-x86-64.xml"
    )


def test_native_windows_pe_x86_64_data_flow_mutation_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-data-flow-mutation-x86-64-transactional")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require native PE x86-64 DataFlowMutation transactional JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload native PE x86-64 DataFlowMutation transactional evidence"
    )
    required_cases = (
        "test_pe_x86_64_data_flow_mutates_dead_register_and_preserves_native_output",
        "test_pe_x86_64_data_flow_probability_zero_is_byte_noop",
        "test_pe_x86_64_data_flow_partial_write_failure_restores_full_image",
    )

    expect(
        smoke["if"] == "runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-data-flow-mutation-x86-64-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == gate["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-data-flow-mutation-x86-64-transactional.xml"
    )


def test_native_windows_pe_x86_64_code_mobility_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-code-mobility-x86-64-transactional")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86-64 CodeMobility transactional JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload native PE x86-64 CodeMobility transactional evidence"
    )
    required_cases = (
        "test_code_mobility_pe_x86_64_preserves_native_observables",
        "test_pe_x86_64_code_mobility_probability_zero_is_byte_noop",
        "test_pe_x86_64_code_mobility_partial_write_restores_full_image",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-code-mobility-x86-64-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == gate["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-code-mobility-x86-64-transactional.xml"
    )


def test_native_windows_pe_x86_code_mobility_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-code-mobility-x86-transactional")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86 CodeMobility transactional JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 CodeMobility transactional evidence")
    required_cases = (
        "test_code_mobility_pe_x86_preserves_native_observables",
        "test_pe_x86_code_mobility_probability_zero_is_full_image_noop",
        "test_pe_x86_code_mobility_partial_write_restores_full_image",
    )
    condition = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == condition
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-code-mobility-x86-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == condition
        and gate["shell"] == "bash"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == condition
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-code-mobility-x86-transactional.xml"
        and upload["with"]["retention-days"] == _PE_CODE_MOBILITY_X86_ARTIFACT_RETENTION_DAYS
    )


def test_native_windows_pe_x86_stack_strings_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-stackstrings-x86-transactional")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86 StackStrings transactional JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 StackStrings transactional evidence")
    required_cases = (
        "test_stack_strings_pe_x86_preserves_native_result",
        "test_stack_strings_pe_x86_probability_zero_is_full_image_noop",
        "test_stack_strings_pe_x86_partial_write_restores_full_image",
        "test_stack_strings_pe_x86_validator_rejection_restores_full_image",
        "test_stack_strings_pe_x86_validator_exception_restores_full_image",
    )
    condition = "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"

    expect(
        smoke["if"] == condition
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-stackstrings-x86-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == condition
        and gate["shell"] == "bash"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == condition
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-stackstrings-x86-transactional.xml"
        and upload["with"]["retention-days"] == _PE_CODE_MOBILITY_X86_ARTIFACT_RETENTION_DAYS
    )


def test_native_windows_pe_x86_64_function_outlining_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-function-outlining-x86-64-transactional")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require native PE x86-64 FunctionOutlining transactional JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload native PE x86-64 FunctionOutlining transactional evidence"
    )
    required_cases = (
        "test_function_outlining_pe_x86_64_preserves_native_observables",
        "test_pe_x86_64_function_outlining_probability_zero_is_byte_noop",
        "test_pe_x86_64_function_outlining_partial_write_restores_full_image",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-function-outlining-x86-64-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"]
        == "always() && runner.os == 'Windows' && runner.arch == 'X64' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == gate["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-function-outlining-x86-64-transactional.xml"
    )


def test_native_windows_pe_x86_64_anti_disassembly_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native PE x86-64 AntiDisassembly smoke")
    gate = next(step for step in steps if step["name"] == "Require native PE x86-64 AntiDisassembly evidence")
    required_cases = (
        "test_anti_disassembly_pe_x86_64_preserves_native_result",
        "test_pe_x86_64_anti_disassembly_probability_zero_is_byte_noop",
        "test_pe_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image",
    )

    expect(
        smoke["if"]
        == (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        )
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-anti-disassembly-x86-64.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
    )


def test_native_windows_pe_x86_anti_disassembly_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native PE x86 AntiDisassembly smoke")
    gate = next(step for step in steps if step["name"] == "Require native PE x86 AntiDisassembly evidence")
    required_cases = (
        "test_anti_disassembly_pe_x86_preserves_native_result",
        "test_pe_x86_anti_disassembly_probability_zero_is_byte_noop",
        "test_pe_x86_anti_disassembly_validation_rejection_rolls_back_full_image",
    )

    expect(
        smoke["if"]
        == (
            "always() && runner.os == 'Windows' && matrix.python-version == '3.12' "
            "&& steps.pe-stackstrings-x86.outcome == 'success'"
        )
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-anti-disassembly-x86.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
    )


def test_native_windows_pe_x86_64_api_hashing_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-api-hashing-x64-native"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native PE x86-64 APIHashing test")
    gate = next(
        step for step in steps if step["name"] == "Require complete native Windows PE x86-64 APIHashing JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native APIHashing evidence")
    selectors = (
        "test_api_hashing_pe_x86_64_preserves_native_execution",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports",
        "test_api_hashing_pe_x64_resolves_direct_export_and_preserves_all_arguments",
        "test_api_hashing_pe_x64_forwarded_export_uses_verified_loader_fallback",
    )
    required_cases = (
        "test_api_hashing_pe_x86_64_preserves_native_execution",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports[ror13]",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports[ror7]",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports[djb2]",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports[fnv1a]",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports[crc32]",
        "test_api_hashing_pe_x64_resolves_direct_export_and_preserves_all_arguments",
        "test_api_hashing_pe_x64_forwarded_export_uses_verified_loader_fallback",
    )

    expect(
        job["runs-on"] == "windows-latest"
        and job["timeout-minutes"] == _NATIVE_PE_API_HASHING_JOB_TIMEOUT_MINUTES
        and "mingw-w64-x86_64-gcc"
        in next(step for step in steps if step.get("uses") == "msys2/setup-msys2@v2")["with"]["install"]
        and "pip install -r requirements.txt"
        in next(step for step in steps if step["name"] == "Install Python dependencies")["run"]
        and '--junitxml="$RUNNER_TEMP/windows-pe-api-hashing-x86-64-native.xml"' in smoke["run"]
        and all(selector in smoke["run"] for selector in selectors)
        and gate["if"] == "always()"
        and gate["shell"] == "bash"
        and all(case in gate["run"] for case in required_cases)
        and ".//failure" in gate["run"]
        and ".//error" in gate["run"]
        and ".//skipped" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-api-hashing-x86-64-native.xml"
    )


def test_native_windows_pe_x86_api_hashing_requires_complete_transactional_junit() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-api-hashing-x86-transactional")
    gate = next(
        step for step in steps if step["name"] == "Require native PE x86 APIHashing transactional JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86 APIHashing transactional evidence")
    required_cases = (
        "test_api_hashing_pe_x86_direct_iat_fallback_preserves_native_execution",
        "test_api_hashing_pe_x86_resolves_unnamed_import_thunk",
        "test_api_hashing_pe_x86_unconfigured_import_is_full_image_noop",
        "test_api_hashing_pe_x86_partial_stub_write_restores_full_image",
        "test_api_hashing_pe_x86_resolves_direct_kernel32_export_despite_poisoned_iat",
        "test_api_hashing_pe_x86_direct_export_empty_api_list_is_full_image_noop",
        "test_api_hashing_pe_x86_direct_export_partial_stub_write_restores_full_image",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and smoke["continue-on-error"] is True
        and '--junitxml="$RUNNER_TEMP/windows-pe-api-hashing-x86-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == gate["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-api-hashing-x86-transactional.xml"
    )


def test_linux_ci_requires_macho_arm64_emulated_parity_preview_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "macho-arm64-parity-previews")
    require = next(step for step in steps if step["name"] == "Require Mach-O ARM64 parity preview evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 parity preview evidence")
    cases = (
        "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
        "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result",
        "test_macho_arm64_unsupported_encodings_leave_image_unchanged",
        "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/macho-arm64-parity-previews.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.macho-arm64-parity-previews.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-parity-previews.xml"
    )


def test_linux_ci_requires_macho_arm32_a32_emulated_parity_preview_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "macho-arm32-a32-pattern-preview")
    require = next(step for step in steps if step["name"] == "Require Mach-O ARM32 A32 parity preview evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM32 A32 parity preview evidence")
    cases = (
        "test_macho_arm32_a32_pattern_substitution_preserves_flags_and_execution",
        "tests/unit/test_pattern_substitution_macho_arm32.py",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/macho-arm32-a32-pattern-preview.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.macho-arm32-a32-pattern-preview.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm32-a32-pattern-preview.xml"
    )


def test_linux_ci_requires_macho_arm32_a32_mutation_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "macho-a32-opaque-cff")
    require = next(step for step in steps if step["name"] == "Require exact Mach-O A32 mutation evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O A32 mutation evidence")
    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and "continue-on-error" not in smoke
        and "pytest -s -vv" in smoke["run"]
        and "test_macho_arm32_opaque_predicates.py" in smoke["run"]
        and "test_control_flow_flattening_macho_arm32_a32.py" in smoke["run"]
        and "test_data_flow_mutation_macho_arm32_a32.py" in smoke["run"]
        and "test_anti_disassembly_macho_arm32_a32.py" in smoke["run"]
        and "test_pattern_substitution_macho_arm32.py" in smoke["run"]
        and "test_stack_strings_macho_arm32_a32.py" in smoke["run"]
        and "${RUNNER_TEMP}/macho-a32-mutations.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["OPAQUE_EVIDENCE_OUTCOME"] == "${{ steps.macho-a32-opaque-cff.outcome }}"
        and "scripts/validate_junit_evidence.py" in require["run"]
        and "--profile macho-arm32-a32-mutations" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-a32-mutations.xml"
    )


def test_macho_arm64_control_flow_flattening_workflow_requires_exact_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "macho-arm64-cff-native-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["native-cff"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM64 ControlFlowFlattening cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM64 ControlFlowFlattening evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 ControlFlowFlattening evidence")
    required_cases = (
        "test_macho_arm64_cff_nop_sled_preserves_native_observables",
        "test_macho_arm64_cff_probability_zero_is_full_image_noop",
        "test_macho_arm64_cff_partial_write_restores_full_image",
        "test_macho_arm64_cff_validation_rejection_restores_full_image",
        "test_macho_arm64_cff_validator_exception_restores_full_image",
    )
    expect(
        workflow["on"]["push"]["branches"] == ["main"]
        and "workflow_dispatch" in workflow["on"]
        and job["runs-on"] == "macos-latest"
        and job["timeout-minutes"] == _MACHO_ARM64_CFF_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM64_CFF_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile macho-arm64-control-flow-flattening" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-control-flow-flattening-native.xml"
    )


def test_macho_arm64_pattern_substitution_workflow_requires_exact_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "macho-arm64-pattern-substitution-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["native-pattern-substitution"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM64 PatternSubstitution cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM64 PatternSubstitution evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 PatternSubstitution evidence")
    required_cases = (
        "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
        "test_macho_arm64_pattern_substitution_probability_zero_is_full_image_noop",
        "test_macho_arm64_pattern_substitution_partial_write_restores_full_image",
        "test_macho_arm64_pattern_substitution_validation_rejection_restores_full_image",
        "test_macho_arm64_pattern_substitution_validator_exception_restores_full_image",
    )
    expect(
        workflow["on"]["push"]["branches"] == ["main"]
        and "workflow_dispatch" in workflow["on"]
        and job["runs-on"] == "macos-latest"
        and job["timeout-minutes"] == _MACHO_ARM64_PATTERN_SUBSTITUTION_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM64_PATTERN_SUBSTITUTION_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile macho-arm64-pattern-substitution" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-pattern-substitution-native.xml"
    )


def test_elf_x86_64_pattern_substitution_workflow_requires_native_parity_and_rollback() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "elf-x86-64-pattern-substitution-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["native-pattern-substitution"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF x86-64 PatternSubstitution cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF x86-64 PatternSubstitution evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF x86-64 PatternSubstitution evidence")
    required_cases = (
        "test_pattern_substitution_preserves_flag_live_fixture_exit",
        "test_pattern_substitution_preserves_native_elf_x86_64_result",
        "test_pattern_substitution_and_to_sub_preserves_native_result_and_status_flags",
        "test_pattern_substitution_add_to_lea_preserves_native_output",
        "test_pattern_substitution_sub_small_with_live_carry_is_full_image_noop",
        "tests/integration/test_pattern_substitution_elf_x86_64_mov_ebx_edx_to_lea.py",
        "test_elf_x86_64_mov_ebx_edx_profile_requires_exact_encoding_and_no_relocation",
        "test_elf_x86_64_mov_ebx_edx_to_lea_preserves_values_and_status_flags",
        "test_elf_x86_64_mov_ebx_edx_to_lea_probability_zero_is_full_image_noop",
        "test_elf_x86_64_mov_ebx_edx_to_lea_partial_write_rolls_back_full_image",
        "test_elf_x86_64_mov_ebx_edx_to_lea_validator_rejection_rolls_back_full_image",
        "test_partial_write_reporting_failure_is_restored_without_checkpoint",
        "test_partial_write_reporting_success_is_detected_and_restored",
        "test_failed_partial_write_with_unverifiable_rollback_raises",
        "test_validation_rejection_restores_bytes_without_checkpoint",
        "test_validator_exception_restores_bytes_and_removes_record",
    )
    expect(
        workflow["on"]["push"]["branches"] == ["main"]
        and "workflow_dispatch" in workflow["on"]
        and job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_X86_64_PATTERN_SUBSTITUTION_JOB_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile elf-x86-64-pattern-substitution-native" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-64-pattern-substitution-native.xml"
    )


def test_elf_arm32_a32_opaque_predicates_workflow_requires_exact_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-arm32-a32-opaque-predicates-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF ARM32 A32 OpaquePredicates cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF ARM32 A32 OpaquePredicates evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 OpaquePredicates evidence")
    required_cases = (
        "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state",
        "test_elf_arm32_a32_opaque_predicate_rejects_non_nop_and_rolls_back_partial_write",
        "test_elf_arm32_a32_opaque_predicate_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_opaque_predicate_validation_rejection_restores_full_image",
        "test_elf_arm32_a32_opaque_predicate_validator_exception_restores_full_image",
        "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_A32_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES
        and "clang lld" in next(step for step in steps if step["name"] == "Install A32 fixture toolchain")["run"]
        and smoke["timeout-minutes"] == _ELF_ARM32_A32_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile elf-arm32-a32-opaque-predicates" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-opaque-predicates.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_aarch64_code_mobility_workflow_requires_exact_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-aarch64-code-mobility-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF AArch64 CodeMobility cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF AArch64 CodeMobility evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 CodeMobility evidence")
    required_cases = (
        "test_elf_arm64_code_mobility_preserves_full_emulated_state",
        "test_elf_arm64_code_mobility_rejects_non_executable_elf_without_writes",
        "test_elf_arm64_code_mobility_probability_zero_is_full_image_noop",
        "test_elf_arm64_code_mobility_rolls_back_partial_trampoline_write",
        "test_elf_arm64_code_mobility_validation_rejection_restores_full_image",
        "test_elf_arm64_code_mobility_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_CODE_MOBILITY_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _ELF_AARCH64_CODE_MOBILITY_CASE_TIMEOUT_MINUTES
        and "clang lld" in next(step for step in steps if step["name"] == "Install AArch64 fixture toolchain")["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile elf-aarch64-code-mobility" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-code-mobility.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_arm64_opaque_predicates_workflow_requires_exact_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-arm64-opaque-predicates-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM64 OpaquePredicates cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM64 OpaquePredicates evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 OpaquePredicates evidence")
    required_cases = (
        "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
        "test_macho_arm64_opaque_predicate_rejects_non_nop_entry_without_writes",
        "test_macho_arm64_opaque_predicates_probability_zero_is_full_image_noop",
        "test_macho_arm64_opaque_predicates_partial_write_restores_full_image",
        "test_macho_arm64_opaque_predicates_validation_rejection_restores_full_image",
        "test_macho_arm64_opaque_predicates_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_ARM64_OPAQUE_PREDICATES_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM64_OPAQUE_PREDICATES_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile macho-arm64-opaque-predicates" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-opaque-predicates.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_linux_ci_requires_macho_arm32_a32_data_flow_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "macho-arm32-a32-data-flow-preview")
    require = next(step for step in steps if step["name"] == "Require Mach-O ARM32 A32 DataFlowMutation evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM32 A32 DataFlowMutation evidence")

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and "test_data_flow_mutation_macho_arm32_a32.py" in smoke["run"]
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/macho-arm32-a32-data-flow-preview.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.macho-arm32-a32-data-flow-preview.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm32-a32-data-flow-preview.xml"
    )


def test_linux_ci_requires_macho_arm32_a32_stack_strings_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "macho-arm32-a32-stack-strings-preview")
    require = next(step for step in steps if step["name"] == "Require Mach-O ARM32 A32 StackStrings evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM32 A32 StackStrings evidence")

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and "test_stack_strings_macho_arm32_a32.py" in smoke["run"]
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/macho-arm32-a32-stack-strings-preview.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.macho-arm32-a32-stack-strings-preview.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm32-a32-stack-strings-preview.xml"
    )


def test_macho_arm64_stack_strings_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-arm64-stack-strings-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run Mach-O ARM64 StackStrings emulator cases")
    gate = next(step for step in steps if step["name"] == "Require complete Mach-O ARM64 StackStrings JUnit evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 StackStrings emulator evidence")
    required_cases = (
        "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result[radare2-xrefs]",
        "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result[instruction-fallback]",
        "test_macho_arm64_stack_strings_emulator_normalizes_rva_and_preferred_va_sections",
        "test_macho_arm64_unsupported_encodings_leave_image_unchanged[plain]",
        "test_macho_arm64_unsupported_encodings_leave_image_unchanged[xor-rolling]",
        "test_macho_arm64_stack_strings_probability_zero_is_a_full_image_noop",
        "test_macho_arm64_stack_strings_partial_write_restores_full_image",
        "test_macho_arm64_stack_strings_validator_rejection_restores_full_image",
        "test_macho_arm64_stack_strings_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_ARM64_STACK_STRINGS_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM64_STACK_STRINGS_CASE_TIMEOUT_MINUTES
        and "tests/integration/test_stack_strings_macho_arm64.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/macho-arm64-stack-strings-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and "len(cases) != len(required)" in gate["run"]
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-stack-strings-emulator.xml"
        and upload["with"]["retention-days"] == _BOUNDED_ARM_EMULATOR_ARTIFACT_RETENTION_DAYS
    )


def test_linux_ci_requires_pe_armnt_thumb_emulated_parity_preview_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-armnt-thumb-parity-previews")
    require = next(step for step in steps if step["name"] == "Require PE ARMNT Thumb parity preview evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE ARMNT Thumb parity preview evidence")
    cases = (
        "test_pe_armnt_thumb_pattern_substitution_preserves_flags_and_execution",
        "test_flag_setting_thumb_zero_move_is_rejected_without_writes",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/pe-armnt-thumb-parity-previews.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.pe-armnt-thumb-parity-previews.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-parity-previews.xml"
    )


def test_linux_ci_requires_pe_armnt_thumb_data_flow_preview_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-armnt-thumb-data-flow-preview")
    require = next(step for step in steps if step["name"] == "Require PE ARMNT Thumb DataFlowMutation preview evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE ARMNT Thumb DataFlowMutation preview evidence")
    cases = (
        "test_pe_armnt_thumb_data_flow_mutates_only_supported_leaf_and_preserves_abi",
        "test_data_flow_mutation_rejects_non_armnt_pe_machine_unchanged",
        "test_pe_armnt_thumb_data_flow_probability_zero_is_full_image_noop",
        "test_pe_armnt_thumb_data_flow_partial_write_restores_full_image",
        "test_pe_armnt_thumb_data_flow_validator_rejection_restores_full_image",
        "test_pe_armnt_thumb_data_flow_validator_exception_restores_full_image",
        "tests/unit/test_data_flow_mutation_arm32.py",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/pe-armnt-thumb-data-flow-preview.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.pe-armnt-thumb-data-flow-preview.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and all(case in require["run"] for case in cases[:-1])
        and all(token in require["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-data-flow-preview.xml"
        and upload["with"]["retention-days"] == _PE_ARMNT_DATA_FLOW_REPORT_RETENTION_DAYS
    )


def test_linux_ci_requires_pe_armnt_thumb_stack_strings_preview_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-armnt-thumb-stack-strings-preview")
    require = next(step for step in steps if step["name"] == "Require PE ARMNT Thumb StackStrings preview evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE ARMNT Thumb StackStrings preview evidence")
    required_cases = (
        "test_pe_armnt_thumb_stack_strings_mutates_and_preserves_execution[xor_single]",
        "test_pe_armnt_thumb_stack_strings_mutates_and_preserves_execution[add_shift]",
        "test_pe_armnt_thumb_unsupported_encoding_is_rejected_without_writes",
        "test_pe_armnt_thumb_probability_zero_is_full_image_noop",
        "test_pe_armnt_thumb_partial_write_restores_full_image",
        "test_pe_armnt_thumb_validator_rejection_restores_full_image",
        "test_pe_armnt_thumb_validator_exception_restores_full_image",
        "test_pe_armnt_thumb_unaligned_caller_stack_is_rejected_without_writes",
    )

    expect(
        smoke["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and smoke["timeout-minutes"] == _NATIVE_PE_SMOKE_STEP_TIMEOUT_MINUTES
        and smoke["continue-on-error"] is True
        and "pytest -s -vv" in smoke["run"]
        and "test_stack_strings_pe_armnt_thumb.py" in smoke["run"]
        and "check_critical_skips.py" in smoke["run"]
        and "${RUNNER_TEMP}/pe-armnt-thumb-stack-strings-preview.xml" in smoke["run"]
        and require["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and require["env"]["PREVIEW_SMOKE_OUTCOME"] == "${{ steps.pe-armnt-thumb-stack-strings-preview.outcome }}"
        and "PREVIEW_SMOKE_OUTCOME" in require["run"]
        and "len(cases) != len(required)" in require["run"]
        and all(case in require["run"] for case in required_cases)
        and all(token in require["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-stack-strings-preview.xml"
    )


def test_python_315_is_declared_and_runs_cross_platform_ci() -> None:
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    matrix = workflow["jobs"]["cross-platform-tests"]["strategy"]["matrix"]

    expect(
        project["requires-python"] == ">=3.12,<3.16"
        and "Programming Language :: Python :: 3.15" in project["classifiers"]
        and "3.15" in matrix["python-version"]
    )


def test_elf_aarch64_code_virtualization_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-code-virtualization-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 CodeVirtualization emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete ELF AArch64 CodeVirtualization emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 CodeVirtualization emulator evidence")
    required_cases = (
        "test_public_elf64_aarch64_virtualization_preserves_unicorn_state",
        "test_elf64_aarch64_probability_zero_is_full_image_noop",
        "test_elf64_aarch64_partial_entry_write_rolls_back_both_sites",
        "test_elf64_aarch64_rejects_failed_validation_and_restores_image",
        "test_elf64_aarch64_validator_exception_restores_image",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[et_dyn]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[relocation]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[unwind]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[incoming_cave_reference]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[symbol_ownership]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[missing_symbols]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[entrypoint_cave]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[second_page_alias]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[missing_cave]",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation[relocatable]",
        "test_elf64_aarch64_support_cell_is_dispatched",
        "test_elf64_aarch64_candidate_must_fit_validated_text",
    )
    smoke_selectors = (
        "test_public_elf64_aarch64_virtualization_preserves_unicorn_state",
        "test_elf64_aarch64_probability_zero_is_full_image_noop",
        "test_elf64_aarch64_partial_entry_write_rolls_back_both_sites",
        "test_elf64_aarch64_rejects_failed_validation_and_restores_image",
        "test_elf64_aarch64_validator_exception_restores_image",
        "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation",
        "test_elf64_aarch64_support_cell_is_dispatched",
        "test_elf64_aarch64_candidate_must_fit_validated_text",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_CODE_VIRTUALIZATION_TIMEOUT_MINUTES
        and smoke["run"].startswith("python -W error -m pytest -q --no-cov --tb=short")
        and "elf-aarch64-code-virtualization-emulator.xml" in smoke["run"]
        and all(case in smoke["run"] for case in smoke_selectors)
        and gate["if"] == "always()"
        and "bad_results" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and all(case in gate["run"] for case in required_cases)
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-code-virtualization-emulator.xml"
    )


def test_elf_x86_32_code_virtualization_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-x86-32-code-virtualization-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF x86-32 CodeVirtualization emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete ELF x86-32 CodeVirtualization emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF x86-32 CodeVirtualization emulator evidence")
    selectors = (
        "test_mov_eax_vm_executes_with_abi_and_flags_preserved",
        "test_bytecode_rejects_empty_or_out_of_range_operations",
        "test_fixed_image_cave_and_installation_on_supported_ia32_images[code_virtualization_elf_x86_32]",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_elf_x86_32]",
        "test_public_pass_rejects_relocatable_or_referenced_cave_images[code_virtualization_elf_x86_32]",
        "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_elf_x86_32]",
        "test_public_pass_rejects_elf_interpreter_loader_without_writes",
        "test_public_pass_rejects_elf_text_alias_without_writes[4]",
        "test_public_pass_rejects_elf_text_alias_without_writes[5]",
        "test_public_pass_rejects_elf_page_rounded_text_alias_without_writes",
        "test_public_pass_rejects_malformed_elf_load_alignment_without_writes[non_power_of_two]",
        "test_public_pass_rejects_malformed_elf_load_alignment_without_writes[incongruent]",
        "test_public_pass_rolls_back_after_trampoline_write_failure[code_virtualization_elf_x86_32]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_elf_x86_32]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_elf_x86_32]",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_X86_32_CODE_VIRTUALIZATION_TIMEOUT_MINUTES
        and smoke["run"].startswith("python -W error -m pytest -q --no-cov --tb=short")
        and "elf-x86-32-code-virtualization-emulator.xml" in smoke["run"]
        and all(selector in smoke["run"] for selector in selectors)
        and gate["if"] == "always()"
        and "bad_results" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and all(selector in gate["run"] for selector in selectors)
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-code-virtualization-emulator.xml"
    )


def test_elf_arm32_a32_code_mobility_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm32-a32-code-mobility-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF ARM32 A32 CodeMobility emulator cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete ELF ARM32 A32 CodeMobility emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 CodeMobility emulator evidence")
    cases = (
        "test_elf_arm32_a32_code_mobility_preserves_machine_state",
        "test_elf_arm32_a32_does_not_use_symbol_owned_zero_cave_without_xrefs",
        "test_elf_arm32_a32_rejects_et_dyn_without_writes",
        "test_elf_arm32_a32_rolls_back_partial_trampoline_write",
        "test_elf_arm32_a32_unrecoverable_cave_rollback_aborts_pipeline_without_saving",
        "test_elf_arm32_a32_probability_zero_is_byte_identical",
        "test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_dynamic]",
        "test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_interp]",
        "test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_gnu_eh_frame]",
        "test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_arm_exidx]",
        "test_elf_arm32_a32_rejects_relocation_section_without_writes",
        "test_elf_arm32_a32_rejects_malformed_load_alignment_without_writes[non_power_of_two]",
        "test_elf_arm32_a32_rejects_malformed_load_alignment_without_writes[incongruent]",
        "test_elf_arm32_a32_rejects_page_aliased_load_without_writes",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_A32_CODE_MOBILITY_TIMEOUT_MINUTES
        and smoke["run"].startswith("python -W error -m pytest -q --no-cov --tb=short")
        and "elf-arm32-a32-code-mobility-emulator.xml" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and gate["if"] == "always()"
        and "bad_results" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and all(case in gate["run"] for case in cases)
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-a32-code-mobility-emulator.xml"
    )


def test_elf_aarch64_opaque_predicates_requires_complete_emulator_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-aarch64-opaque-predicates-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 OpaquePredicates emulator cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete ELF AArch64 OpaquePredicates emulator JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 OpaquePredicates emulator evidence")
    cases = (
        "test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes",
        "test_elf_arm64_opaque_predicate_rejects_non_nop_sequences_without_writes",
        "test_elf_arm64_opaque_predicate_rejects_interior_xrefs_without_writes",
        "test_elf_arm64_opaque_predicate_probability_zero_is_byte_identical",
        "test_elf_arm64_opaque_predicate_validator_rejection_restores_full_image",
        "test_elf_arm64_opaque_predicate_restores_partial_write",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_AARCH64_OPAQUE_PREDICATES_TIMEOUT_MINUTES
        and smoke["run"].startswith("python -W error -m pytest -q --no-cov --tb=short")
        and "elf-aarch64-opaque-predicates-emulator.xml" in smoke["run"]
        and all(case in smoke["run"] for case in cases)
        and gate["if"] == "always()"
        and "bad_results" in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and all(case in gate["run"] for case in cases)
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-aarch64-opaque-predicates-emulator.xml"
    )


def test_macos_ci_exposes_native_keystone_shared_library() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    install = next(step for step in steps if step["name"] == "Install Keystone shared library (macOS)")
    verify = next(step for step in steps if step["name"] == "Verify bundled Keystone library (macOS Intel)")

    expect(
        install["if"] == "runner.os == 'macOS' && runner.arch == 'ARM64'"
        and "brew install keystone" in install["run"]
        and "DYLD_LIBRARY_PATH=$(brew --prefix keystone)/lib" in install["run"]
        and verify["if"] == "runner.os == 'macOS' && runner.arch == 'X64'"
        and "KS_ARCH_X86" in verify["run"]
        and 'asm("nop")' in verify["run"]
    )


def test_macos_differential_wheel_smoke_exposes_native_keystone_shared_library() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-differential"]["steps"]
    keystone_index = next(
        index for index, step in enumerate(steps) if step["name"] == "Install Keystone shared library (macOS)"
    )
    dependencies_index = next(
        index for index, step in enumerate(steps) if step["name"] == "Install dependencies and package"
    )
    keystone_setup = steps[keystone_index]["run"]

    expect(
        keystone_index < dependencies_index
        and "brew install keystone" in keystone_setup
        and "DYLD_LIBRARY_PATH=$(brew --prefix keystone)/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" in keystone_setup
    )


def test_macos_native_macho_smoke_uses_intel_runner_without_rosetta() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["cross-platform-tests"]
    steps = job["steps"]

    expect(
        "macos-latest" in job["strategy"]["matrix"]["os"]
        and "macos-15-intel" in job["strategy"]["matrix"]["os"]
        and not any("Rosetta" in step["name"] for step in steps)
    )


def test_native_arm64_macho_smoke_runs_api_hashing_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native ARM64 Mach-O string smoke")
    gate = next(step for step in steps if step["name"] == "Require native ARM64 Mach-O mutation smoke evidence")
    upload = next(step for step in steps if step["name"] == "Upload native ARM64 Mach-O string evidence")
    required_cases = (
        "test_macho_arm64_string_obfuscation_preserves_native_observables",
        "test_macho_arm64_api_hashing_preserves_native_observables",
        "test_macho_arm64_api_hashing_rejects_non_call_reference_without_changes",
        "test_arm64_branch_encoding_checks_alignment_and_range",
        "test_macho_arm64_import_obfuscation_preserves_native_import_call",
        "test_macho_arm64_import_obfuscation_rejects_unprotected_cave_without_writes",
    )

    expect(
        smoke["if"] == "runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'"
        and "test_macho_arm64_string_obfuscation.py" in smoke["run"]
        and "test_macho_arm64_api_hashing.py" in smoke["run"]
        and "macho-arm64-native-previews.xml" in smoke["run"]
        and gate["if"]
        == "always() && runner.os == 'macOS' && runner.arch == 'ARM64' && matrix.python-version == '3.12'"
        and "len(cases) != len(required)" in gate["run"]
        and "//failure" in gate["run"]
        and "//error" in gate["run"]
        and "//skipped" in gate["run"]
        and all(case in gate["run"] for case in required_cases)
        and upload["if"].startswith("always() && runner.os == 'macOS'")
        and "runner.arch == 'ARM64'" in upload["if"]
        and "matrix.python-version == '3.12'" in upload["if"]
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-native-previews.xml"
    )


def test_native_macho_arm64_cff_gate_requires_transactional_cases() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-differential"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native cross-platform differential smoke")
    gate = next(step for step in steps if step["name"] == "Validate native cross-platform differential evidence")
    required_cases = (
        "test_macho_arm64_cff_nop_sled_preserves_native_observables",
        "test_macho_arm64_cff_probability_zero_is_full_image_noop",
        "test_macho_arm64_cff_partial_write_restores_full_image",
        "test_macho_arm64_cff_validation_rejection_restores_full_image",
        "test_macho_arm64_cff_validator_exception_restores_full_image",
    )

    expect(
        "test_macho_arm64_control_flow_flattening.py" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and all(case in gate["run"] for case in required_cases[1:])
        and "cross-platform-differential.xml" in smoke["run"]
        and 'suite.findall(".//skipped")' in gate["run"]
    )


def test_elf_arm32_constant_unfolding_gate_requires_full_state_and_rollback_cases() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["elf-arm-32-native"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF ARM32 QEMU user-mode differential")
    gate = next(step for step in steps if step["name"] == "Validate ELF ARM32 QEMU user-mode evidence")
    required_cases = (
        "test_elf_arm32_constant_unfolding_preserves_full_state_for_all_nzcv",
        "test_elf_arm32_constant_unfolding_probability_zero_is_full_image_noop",
        "test_elf_arm32_constant_unfolding_partial_write_restores_full_image",
        "test_elf_arm32_constant_unfolding_validation_rejection_restores_full_image",
        "test_elf_arm32_constant_unfolding_validation_exception_restores_full_image",
    )

    expect(
        "tests/integration/test_constant_unfolding_elf_arm32.py" in smoke["run"]
        and all(case in gate["run"] for case in required_cases)
        and "from scripts.platform_evidence import _REQUIRED_CASES" in gate["run"]
        and "elf-arm-32-qemu-user.xml" in smoke["run"]
    )


def test_elf_arm32_constant_unfolding_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-arm32-constant-unfolding-emulator"]
    steps = job["steps"]
    system_dependencies = next(step for step in steps if step["name"] == "Install system build dependencies")
    smoke = next(step for step in steps if step["name"] == "Run ELF ARM32 A32 ConstantUnfolding cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF ARM32 A32 ConstantUnfolding evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 ConstantUnfolding emulator evidence")

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "gcc-arm-linux-gnueabihf" in system_dependencies["run"]
        and "qemu-user" in system_dependencies["run"]
        and "pytest" in smoke["run"]
        and "tests/integration/test_constant_unfolding_elf_arm32.py" in smoke["run"]
        and "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/elf-arm32-a32-constant-unfolding.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and "--profile elf-arm32-constant-unfolding" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_aarch64_control_flow_flattening_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-aarch64-control-flow-flattening-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 ControlFlowFlattening cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF AArch64 ControlFlowFlattening evidence")
    upload = next(
        step for step in steps if step["name"] == "Upload ELF AArch64 ControlFlowFlattening emulator evidence"
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "tests/integration/test_control_flow_flattening_elf_arm64.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-control-flow-flattening.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and "--profile elf-aarch64-control-flow-flattening" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_aarch64_pattern_substitution_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-aarch64-pattern-substitution-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 PatternSubstitution cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF AArch64 PatternSubstitution evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 PatternSubstitution emulator evidence")

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "tests/integration/test_pattern_substitution_elf_arm64.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-pattern-substitution.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and "--profile elf-aarch64-pattern-substitution" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_aarch64_stack_strings_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-aarch64-stack-strings-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF AArch64 StackStrings cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF AArch64 StackStrings evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF AArch64 StackStrings emulator evidence")

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "tests/integration/test_stack_strings_elf_arm64.py" in smoke["run"]
        and '--junitxml="${RUNNER_TEMP}/elf-aarch64-stack-strings.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and "--profile elf-aarch64-stack-strings" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_x86_32_stack_strings_has_an_exact_transactional_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-x86-32-stack-strings-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF x86-32 StackStrings cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF x86-32 StackStrings evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF x86-32 StackStrings evidence")
    required_cases = (
        "test_elf_x86_32_stack_strings_preserves_exit_code",
        "test_elf_x86_32_stack_strings_probability_zero_is_full_image_noop",
        "test_elf_x86_32_stack_strings_rejects_multiple_references_without_writes",
        "test_elf_x86_32_stack_strings_partial_write_restores_full_image",
        "test_elf_x86_32_stack_strings_validation_rejection_restores_full_image",
        "test_elf_x86_32_stack_strings_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_X86_32_STACK_STRINGS_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _ELF_X86_32_STACK_STRINGS_CASE_TIMEOUT_MINUTES
        and "clang lld" in " ".join(step.get("run", "") for step in steps)
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile elf-x86-32-stack-strings" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-32-stack-strings.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_arm64_short_jump_patching_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-arm64-short-jump-patching-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM64 ShortJumpPatching cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM64 ShortJumpPatching evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 ShortJumpPatching evidence")
    required_cases = (
        "test_macho_arm64_short_jump_patching_preserves_emulated_observables",
        "test_macho_arm64_short_jump_patching_probability_zero_is_full_image_noop",
        "test_macho_arm64_short_jump_patching_rejects_no_nop_slack_without_writes",
        "test_macho_arm64_short_jump_patching_partial_write_restores_full_image",
        "test_macho_arm64_short_jump_patching_validation_rejection_restores_full_image",
        "test_macho_arm64_short_jump_patching_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_ARM64_SHORT_JUMP_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM64_SHORT_JUMP_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile macho-arm64-short-jump-patching" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-short-jump-patching.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_angr_optional_dependencies_skip_intel_macos_until_native_build_is_supported() -> None:
    requirements = (_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    requirement_lines = [line for line in requirements if line.startswith("angr>=")]
    extras = project["project"]["optional-dependencies"]
    extra_requirements = [
        dependency
        for name in ("enhanced", "syntia", "all")
        for dependency in extras[name]
        if dependency.startswith("angr>=")
    ]
    marker_values = {
        "platform_system": "Darwin",
        "platform_machine": "x86_64",
        "python_version": "3.12",
    }

    expect(
        len(requirement_lines) == 1
        and len(extra_requirements) == _EXPECTED_ANGR_OPTIONAL_EXTRA_COUNT
        and all(not Requirement(line).marker.evaluate(marker_values) for line in requirement_lines)
        and all(not Requirement(line).marker.evaluate(marker_values) for line in extra_requirements)
        and all(
            Requirement(line).marker.evaluate({**marker_values, "platform_machine": "arm64"})
            for line in requirement_lines + extra_requirements
        )
        and all(
            Requirement(line).marker.evaluate({**marker_values, "platform_system": "Linux"})
            for line in requirement_lines + extra_requirements
        )
        and all(
            not Requirement(line).marker.evaluate({**marker_values, "platform_system": "Windows"})
            for line in requirement_lines + extra_requirements
        )
    )


def test_ubuntu_ci_preserves_floating_point_varargs_repro_on_failure() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    broad_suite = next(step for step in steps if step["name"] == "Run broad Linux tests with coverage")
    artifact_upload = next(
        step for step in steps if step["name"] == "Upload floating-point varargs repro files after Linux test failure"
    )

    expect(
        '--basetemp="${RUNNER_TEMP}/pytest-$(basename "$test_dir")"' in broad_suite["run"]
        and artifact_upload["if"] == "failure() && runner.os == 'Linux' && matrix.python-version == '3.12'"
        and "pytest-integration/**/test_virtualized_elf_preserves*/floating_point_varargs*"
        in artifact_upload["with"]["path"]
    )


def test_integration_ci_preserves_clang_switch_table_repro_on_failure() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["integration-tests"]
    steps = job["steps"]
    integration_run = next(step for step in steps if step["name"] == "Run integration tests")
    system_dependencies = next(step for step in steps if step["name"] == "Install system dependencies")
    artifact_upload = next(
        step for step in steps if step["name"] == "Upload Clang switch-table repro files after integration failure"
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and "timeout 30m sudo apt-get" in system_dependencies["run"]
        and '--basetemp="${RUNNER_TEMP}/pytest-integration"' in integration_run["run"]
        and artifact_upload["if"] == "failure()"
        and artifact_upload["with"]["path"] == "${{ runner.temp }}/pytest-integration/test_vm_semantic_campaign*"
        and artifact_upload["with"]["retention-days"] == _INTEGRATION_REPRO_RETENTION_DAYS
    )


def test_native_linux_elf_x86_64_block_reordering_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["integration-tests"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native ELF x86-64 BlockReordering evidence cases")
    gate = next(step for step in steps if step["name"] == "Require complete native ELF x86-64 BlockReordering evidence")
    upload = next(step for step in steps if step["name"] == "Upload native ELF x86-64 BlockReordering evidence")
    required_cases = (
        "test_elf_x86_64_block_reordering_preserves_native_branch_outcomes",
        "test_elf_x86_64_block_reordering_probability_zero_is_byte_noop",
    )

    expect(
        workflow["jobs"]["integration-tests"]["runs-on"] == "ubuntu-24.04"
        and smoke["if"] == "always()"
        and smoke["continue-on-error"] is True
        and "elf-x86-64-block-reordering-native.xml" in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and '".//failure"' in gate["run"]
        and '".//error"' in gate["run"]
        and '".//skipped"' in gate["run"]
        and "len(cases) != len(required)" in gate["run"]
        and "duplicates" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-x86-64-block-reordering-native.xml"
    )


def test_long_campaign_workflows_use_distinct_intended_concurrency() -> None:
    differential = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    )["concurrency"]
    adversarial = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")
    )["concurrency"]

    expect(
        differential["cancel-in-progress"] is False
        and "${{ github.run_id }}" in differential["group"]
        and adversarial["cancel-in-progress"] is False
        and adversarial["group"] == "adversarial-benchmark-${{ github.ref }}"
    )


def test_adversarial_workflow_retries_bounded_ghidra_download_failures() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "adversarial-benchmark.yml").read_text(encoding="utf-8")
    download = workflow.split("- name: Install Ghidra headless analyzer", 1)[1].split(
        "- name: Install system dependencies", 1
    )[0]

    expect(
        "curl --fail --location --connect-timeout 30 --max-time 900" in download
        and "--retry 5 --retry-all-errors --retry-delay 5" in download
        and "sha256sum --check" in download
    )


def test_macho_arm64_block_reordering_has_required_object_evidence_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-arm64-block-reordering-native"]
    steps = job["steps"]
    host = next(step for step in steps if step["name"] == "Require native Apple Silicon runner")
    smoke = next(step for step in steps if step["name"] == "Run Mach-O ARM64 BlockReordering native and object cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete Mach-O ARM64 BlockReordering native JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM64 BlockReordering native evidence")
    required_cases = (
        "test_macho_aarch64_block_reordering_mutates_real_function_and_preserves_full_state",
        "test_macho_aarch64_block_reordering_probability_zero_is_full_image_noop",
        "test_macho_aarch64_block_reordering_restores_partial_write_failure",
        "test_macho_aarch64_block_reordering_preserves_native_linked_behavior",
        "test_macho_aarch64_unsafe_objects_are_rejected_byte_invariant",
        "test_macho_aarch64_rejects_non_object_header_without_writing",
    )

    expect(
        job["runs-on"] == "macos-latest"
        and 'platform.machine().lower() not in {"arm64", "aarch64"}' in host["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/macho-arm64-block-reordering-native.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(
            f"test_macho_aarch64_unsafe_objects_are_rejected_byte_invariant[{case}]" in gate["run"]
            for case in ("external_xref", "relocation", "unwind", "unsupported")
        )
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm64-block-reordering-native.xml"
    )


def test_elf_api_hashing_and_import_obfuscation_have_complete_transactional_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["integration-tests"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run ELF APIHashing and ImportObfuscation evidence cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete ELF APIHashing and ImportObfuscation JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload ELF APIHashing and ImportObfuscation evidence")
    required_cases = (
        "test_elf_aarch64_api_hashing_preserves_plt_observables_and_hash_marker",
        "test_elf_aarch64_api_hashing_empty_api_list_is_full_image_noop",
        "test_elf_aarch64_api_hashing_partial_write_restores_full_image[stub]",
        "test_elf_aarch64_api_hashing_partial_write_restores_full_image[call-site]",
        "test_elf_aarch64_api_hashing_validator_rejection_restores_full_image",
        "test_elf_aarch64_api_hashing_rolls_back_unsupported_import_call",
        "test_elf_aarch64_api_hashing_rejects_non_jump_slot_relocation",
        "test_elf_aarch64_api_hashing_partial_write_claimed_success_is_detected_and_restored[stub]",
        "test_elf_aarch64_api_hashing_partial_write_claimed_success_is_detected_and_restored[call-site]",
        "test_elf_aarch64_api_hashing_unverifiable_partial_rollback_raises_fatal_error[stub]",
        "test_elf_aarch64_api_hashing_unverifiable_partial_rollback_raises_fatal_error[call-site]",
        "test_elf_aarch64_api_hashing_validator_exception_restores_full_image",
        "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables",
        "test_elf_x86_32_api_hashing_with_no_selected_apis_is_full_image_noop",
        "test_elf_x86_32_api_hashing_rejects_non_call_reference_without_changes",
        "test_elf_x86_32_api_hashing_rolls_back_partial_callsite_write",
        "test_elf_x86_32_api_hashing_trampoline_preserves_native_exit_code",
        "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables",
        "test_elf_x86_32_import_obfuscation_probability_zero_is_full_image_noop",
        "test_elf_x86_32_import_obfuscation_rolls_back_partial_callsite_write",
        "test_elf_x86_32_import_obfuscation_rejects_non_call_reference_without_changes",
        "test_elf_x86_32_import_obfuscation_preserves_native_exit_code",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/elf-api-import-transactional.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-api-import-transactional.xml"
    )


def test_macho_x86_64_import_obfuscation_has_complete_native_evidence_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-x86-64-block-reordering-native"]
    steps = job["steps"]
    smoke = next(
        step for step in steps if step["name"] == "Run native x86-64 Mach-O ImportObfuscation transactional cases"
    )
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete native x86-64 Mach-O ImportObfuscation JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O ImportObfuscation evidence")
    required_cases = (
        "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables",
        "test_macho_x86_64_import_obfuscation_probability_zero_is_full_image_noop",
        "test_macho_x86_64_import_obfuscation_rolls_back_partial_call_site_write",
        "test_macho_x86_64_import_obfuscation_rolls_back_partial_stub_write",
    )

    expect(
        job["runs-on"] == "macos-15-intel"
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-import-obfuscation-native.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-import-obfuscation-native.xml"
    )


def test_macho_x86_64_api_hashing_has_complete_native_evidence_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-x86-64-block-reordering-native"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O APIHashing transactional cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete native x86-64 Mach-O APIHashing JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O APIHashing evidence")
    required_cases = (
        "test_macho_x86_64_api_hashing_preserves_native_observables",
        "test_macho_x86_64_api_hashing_unconfigured_imports_are_full_image_noop",
        "test_macho_x86_64_api_hashing_partial_callsite_failure_restores_full_image",
        "test_macho_x86_64_api_hashing_validator_rejection_restores_full_image",
        "test_macho_x86_64_api_hashing_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "macos-15-intel"
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-api-hashing-native.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-api-hashing-native.xml"
    )


def test_macho_x86_64_instruction_substitution_has_complete_native_evidence_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-x86-64-instruction-substitution-native"]
    steps = job["steps"]
    host = next(step for step in steps if step["name"] == "Verify native macOS x86-64 host and clang")
    radare2 = next(step for step in steps if step["name"] == "Install pinned radare2 release package")
    dependencies = next(step for step in steps if step["name"] == "Install runtime and test dependencies")
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O InstructionSubstitution cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete native x86-64 Mach-O InstructionSubstitution JUnit evidence"
    )
    upload = next(
        step for step in steps if step["name"] == "Upload native x86-64 Mach-O InstructionSubstitution evidence"
    )
    required_cases = (
        "test_macho_x86_64_instruction_substitution_preserves_native_observables[O0]",
        "test_macho_x86_64_instruction_substitution_preserves_native_observables[O2]",
        "test_macho_x86_64_instruction_substitution_rolls_back_rejected_mutations",
        "test_macho_x86_64_instruction_substitution_probability_zero_is_full_image_noop",
        "test_macho_x86_64_instruction_substitution_partial_write_restores_full_image",
    )
    matrix_steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    cross_platform_test_step = next(
        step for step in matrix_steps if step["name"] == "Run cross-platform package smoke tests"
    )

    expect(
        job["runs-on"] == "macos-15-intel"
        and job["timeout-minutes"] == _MACHO_X86_64_INSTRUCTION_SUBSTITUTION_JOB_TIMEOUT_MINUTES
        and any(step["name"] == "Set up Python 3.12" and step["with"]["python-version"] == "3.12" for step in steps)
        and 'platform.machine().lower() not in {"x86_64", "amd64"}' in host["run"]
        and 'shutil.which("clang") is None' in host["run"]
        and "radare2-x64-6.2.6.pkg" in radare2["run"]
        and "3552c95c3f0408588ca4711045044c26f380832e54d20f60db863a9ed6d4f6fd" in radare2["run"]
        and "pip install --editable . pytest pytest-cov" in dependencies["run"]
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-instruction-substitution-native.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-instruction-substitution-native.xml"
        and "not test_macho_x86_64_instruction_substitution_" in cross_platform_test_step["run"]
        and not any(step["name"] == "Run native x86-64 Mach-O InstructionSubstitution cases" for step in matrix_steps)
    )


def test_macho_i386_and_arm32_nop_object_profiles_have_complete_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["macho-x86-64-block-reordering-native"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run Mach-O i386 and ARM32 NOP object cases")
    gate = next(
        step for step in steps if step["name"] == "Require complete Mach-O i386 and ARM32 NOP object JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload Mach-O i386 and ARM32 NOP object evidence")
    required_cases = (
        "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout",
        "test_macho_x86_nop_insertion_preserves_safe_forms_and_rejects_unsafe_registers",
        "test_macho_x86_nop_insertion_probability_zero_is_a_full_image_noop",
        "test_macho_x86_nop_insertion_skips_non_object_images_byte_for_byte",
        "test_macho_x86_nop_insertion_validation_rejection_restores_full_image",
        "test_macho_x86_nop_insertion_validator_exception_restores_full_image",
        "test_macho_x86_nop_insertion_restores_partial_write",
        "test_macho_x86_nop_insertion_restores_incomplete_successful_write",
        "test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout",
        "test_macho_arm32_nop_insertion_replaces_a32_nop_and_preserves_full_state",
        "test_macho_arm32_nop_insertion_probability_zero_is_a_byte_noop",
        "test_macho_arm32_nop_insertion_leaves_indirect_branch_unchanged",
        "test_macho_arm32_nop_insertion_rejects_non_object_without_writes",
        "test_macho_arm32_nop_insertion_validation_rejection_restores_full_image",
        "test_macho_arm32_nop_insertion_validator_exception_restores_full_image",
        "test_macho_arm32_nop_insertion_restores_partial_instruction_write",
        "test_macho_arm32_nop_insertion_restores_after_failed_instruction_readback",
    )

    expect(
        job["runs-on"] == "macos-15-intel"
        and all(case in smoke["run"] for case in required_cases)
        and '--junitxml="${RUNNER_TEMP}/macho-nop-object-native.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-nop-object-native.xml"
    )


def test_native_elf_arm64_string_obfuscation_has_exact_case_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["elf-arm64-nop-native"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native ELF ARM64 NOP and register-substitution cases")
    gate = next(step for step in steps if step["name"] == "Require complete native ELF ARM64 JUnit evidence")
    required_cases = (
        "test_elf_arm64_string_obfuscation_preserves_emulated_exit_code",
        "test_elf_arm64_string_obfuscation_changes_only_unreferenced_string_data",
        "test_elf_arm64_string_obfuscation_probability_zero_is_full_image_noop",
        "test_elf_arm64_string_obfuscation_partial_write_restores_full_image",
        "test_elf_arm64_string_obfuscation_validation_rejection_restores_full_image",
        "test_elf_arm64_string_obfuscation_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04-arm"
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
    )


def test_native_macho_x86_64_string_obfuscation_has_exact_case_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "macho-x86-64-native-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["string-obfuscation"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O StringObfuscation cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete native x86-64 Mach-O StringObfuscation JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O StringObfuscation evidence")
    required_cases = (
        "test_macho_x86_64_string_obfuscation_preserves_native_observables",
        "test_macho_x86_64_string_obfuscation_probability_zero_is_full_image_noop",
        "test_macho_x86_64_string_obfuscation_partial_write_restores_full_image",
        "test_macho_x86_64_string_obfuscation_validation_rejection_restores_full_image",
        "test_macho_x86_64_string_obfuscation_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "macos-15-intel"
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-string-obfuscation-native.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_bounded_elf_arm32_and_pe_armnt_profiles_have_exact_emulator_gate() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["integration-tests"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run bounded ELF ARM32 and PE ARMNT emulator profiles")
    gate = next(
        step for step in steps if step["name"] == "Require complete bounded ELF ARM32 and PE ARMNT JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload bounded ELF ARM32 and PE ARMNT evidence")
    required_cases = (
        "test_elf_arm32_import_obfuscation_preserves_emulated_call",
        "test_elf_arm32_import_obfuscation_probability_zero_is_full_image_noop",
        "test_elf_arm32_import_obfuscation_rejects_shared_page_permission_mismatch",
        "test_elf_arm32_import_obfuscation_rejects_pie_without_writes",
        "test_elf_arm32_import_obfuscation_rejects_claimed_cave_without_writes[symbol]",
        "test_elf_arm32_import_obfuscation_rejects_claimed_cave_without_writes[xref]",
        "test_elf_arm32_import_obfuscation_rejects_claimed_cave_without_writes[entry]",
        "test_elf_arm32_import_obfuscation_rejects_conditional_import_references_without_writes",
        "test_elf_arm32_import_obfuscation_restores_partial_callsite_failure",
        "test_elf_arm32_import_obfuscation_restores_partial_stub_failure",
        "test_elf_arm32_a32_anti_disassembly_preserves_full_state",
        "test_elf_arm32_a32_anti_disassembly_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_anti_disassembly_rejects_entry_into_second_nop_without_writes",
        "test_elf_arm32_a32_anti_disassembly_rejects_non_nops_without_writes",
        "test_elf_arm32_a32_anti_disassembly_rejects_interior_xref_without_writes",
        "test_elf_arm32_a32_anti_disassembly_rejects_malformed_load_mapping_without_writes[vaddr_overflow]",
        "test_elf_arm32_a32_anti_disassembly_rejects_malformed_load_mapping_without_writes[page_incongruence]",
        "test_elf_arm32_thumb_anti_disassembly_is_not_treated_as_x86",
        "test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes[et_dyn]",
        "test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes[pt_dynamic]",
        "test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes[pt_interp]",
        "test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes[relocation]",
        "test_elf_arm32_a32_anti_disassembly_restores_partial_write",
        "test_elf_arm32_a32_anti_disassembly_aborts_when_partial_write_cannot_be_restored",
        "test_elf_arm32_a32_anti_disassembly_restores_validator_rejection",
        "test_elf_arm32_a32_anti_disassembly_restores_validator_exception",
        "test_elf_arm32_a32_reordering_preserves_full_emulated_state",
        "test_elf_arm32_a32_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes[relocatable]",
        "test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes[dynamic_segment]",
        "test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes[unwind_segment]",
        "test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes[bad_alignment]",
        "test_elf_arm32_a32_partial_write_failure_restores_original_bytes",
        "test_elf_arm32_a32_partial_write_exception_restores_original_bytes",
        "test_elf_arm32_a32_successful_write_with_bad_readback_restores_original_bytes",
        "test_elf_arm32_a32_unrecoverable_write_raises_rollback_error",
        "test_elf_arm32_a32_validation_rejection_rolls_back_full_image",
        "test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image",
        "test_nop_insertion_pe_armnt_thumb_probability_zero_is_a_full_image_noop",
        "test_nop_insertion_pe_armnt_thumb_validation_rejection_restores_full_image",
        "test_nop_insertion_pe_armnt_thumb_partial_instruction_write_restores_full_image",
    )
    gate_script = (_ROOT / "scripts" / "validate_bounded_arm32_pe_armnt_junit.py").read_text(encoding="utf-8")

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and all(
            path in smoke["run"]
            for path in (
                "tests/integration/test_import_obfuscation_elf_arm32.py",
                "tests/integration/test_anti_disassembly_elf_arm32_a32.py",
                "tests/integration/test_block_reordering_elf_arm32_a32.py",
                "tests/integration/test_pe_arm32_nop_insertion.py::test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image",
            )
        )
        and all(case in smoke["run"] for case in required_cases[-4:])
        and '--junitxml="${RUNNER_TEMP}/arm32-pe-armnt-bounded-emulator.xml"' in smoke["run"]
        and gate["if"] == "always()"
        and gate["run"].strip() == "python scripts/validate_bounded_arm32_pe_armnt_junit.py"
        and all(case in gate_script for case in required_cases)
        and all(
            token in gate_script
            for token in (".//failure", ".//error", ".//skipped", "missing", "duplicates", "collected no cases")
        )
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/arm32-pe-armnt-bounded-emulator.xml"
    )


def test_pe_armnt_block_reordering_emulator_installs_and_requires_lief() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["pe-armnt-thumb-block-reordering-emulator"]
    steps = job["steps"]
    install = next(step for step in steps if step.get("name") == "Install project and test dependencies")
    require_lief = next(step for step in steps if step.get("name") == "Require LIEF for PE mutation evidence")

    expect(
        '"lief>=0.12.0"' in install["run"]
        and "from r2morph.platform.pe_handler import LIEF_AVAILABLE" in require_lief["run"]
        and "assert LIEF_AVAILABLE" in require_lief["run"]
    )


def test_property_validation_uses_pinned_ubuntu_runner() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))

    expect(workflow["jobs"]["property-validation"]["runs-on"] == "ubuntu-24.04")


def test_pe_arm64_code_mobility_transactional_gate_uses_bash_and_exact_cases() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    run = next(step for step in steps if step.get("id") == "pe-code-mobility-arm64")
    gate = next(step for step in steps if step["name"] == "Require complete PE ARM64 CodeMobility JUnit evidence")
    required_cases = (
        "test_pe_arm64_code_mobility_preserves_emulated_state",
        "test_pe_arm64_code_mobility_probability_zero_is_full_image_noop",
        "test_pe_arm64_code_mobility_partial_write_restores_full_image",
        "test_pe_arm64_code_mobility_validation_rejection_restores_full_image",
        "test_pe_arm64_code_mobility_validation_exception_restores_full_image",
    )

    expect(
        run["shell"] == "bash"
        and run["if"] == "always() && runner.os == 'Windows' && matrix.python-version == '3.12'"
        and all(case in run["run"] for case in required_cases)
        and gate["if"] == run["if"]
        and all(case in gate["run"] for case in required_cases)
        and 'Path(os.environ["RUNNER_TEMP"]) / "windows-pe-code-mobility-arm64.xml"' in gate["run"]
    )


def test_native_pe_x86_64_polymorphic_engine_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step.get("id") == "pe-polymorphic-engine-x86-64-transactional")
    gate = next(
        step for step in steps if step["name"] == "Require complete native PE x86-64 PolymorphicEngine JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native PE x86-64 PolymorphicEngine evidence")
    required_cases = (
        "test_native_pe_x86_64_polymorphic_engine_preserves_execution",
        "test_native_pe_x86_64_polymorphic_engine_disabled_stages_are_full_image_noop",
        "test_native_pe_x86_64_polymorphic_engine_child_rejection_keeps_image_unchanged",
        "test_native_pe_x86_64_polymorphic_engine_partial_write_failure_restores_full_image",
    )
    windows_scope = (
        "always() && runner.os == 'Windows' && matrix.python-version == '3.12' && "
        "steps.install_python_dependencies.outcome == 'success' && steps.msys2-pe-smoke.outcome == 'success'"
    )

    expect(
        smoke["if"] == windows_scope
        and smoke["continue-on-error"] is True
        and smoke["timeout-minutes"] == _PE_POLYMORPHIC_ENGINE_TIMEOUT_MINUTES
        and smoke["shell"] == "bash"
        and '--junitxml="$RUNNER_TEMP/windows-pe-polymorphic-engine-x86-64-transactional.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == windows_scope
        and gate["shell"] == "bash"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == windows_scope
        and upload["with"]["path"] == "${{ runner.temp }}/windows-pe-polymorphic-engine-x86-64-transactional.xml"
    )


def test_native_macho_x86_64_register_substitution_requires_complete_junit_evidence() -> None:
    workflow = yaml.safe_load((_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["cross-platform-tests"]["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O RegisterSubstitution cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete native x86-64 Mach-O RegisterSubstitution JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O RegisterSubstitution evidence")
    required_cases = (
        "test_macho_x86_64_register_substitution_preserves_native_observables",
        "test_macho_x86_64_register_substitution_without_candidates_leaves_image_unchanged",
        "test_macho_x86_64_register_substitution_probability_zero_is_full_image_noop",
        "test_macho_x86_64_register_substitution_partial_write_restores_full_image",
        "test_macho_x86_64_register_substitution_validation_rejection_restores_full_image",
    )
    native_scope = (
        "always() && matrix.os == 'macos-15-intel' && matrix.python-version == '3.12' && "
        "steps.verify_native_macho_x86_64.outcome == 'success'"
    )

    expect(
        smoke["if"] == native_scope
        and smoke["continue-on-error"] is True
        and smoke["timeout-minutes"] == _MACHO_X86_64_REGISTER_SUBSTITUTION_TIMEOUT_MINUTES
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-register-substitution-native.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == native_scope
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == native_scope
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-register-substitution-native.xml"
    )


def test_native_macho_x86_64_data_flow_has_exact_required_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "macho-x86-64-native-evidence.yml").read_text(encoding="utf-8")
    )
    triggers = workflow["on"]
    job = workflow["jobs"]["data-flow-mutation"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run native x86-64 Mach-O DataFlowMutation cases")
    gate = next(
        step
        for step in steps
        if step["name"] == "Require complete native x86-64 Mach-O DataFlowMutation JUnit evidence"
    )
    upload = next(step for step in steps if step["name"] == "Upload native x86-64 Mach-O DataFlowMutation evidence")
    required_cases = (
        "test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        "test_macho_x86_64_data_flow_probability_zero_preserves_full_image",
        "test_macho_x86_64_data_flow_rejects_unsupported_interrupt_without_writes",
        "test_macho_x86_64_data_flow_partial_write_restores_full_image",
        "test_macho_x86_64_data_flow_validation_rejection_restores_full_image",
        "test_macho_x86_64_data_flow_validation_exception_restores_full_image",
    )

    expect(
        triggers["push"]["branches"] == ["main"]
        and triggers["pull_request"]["branches"] == ["main"]
        and "workflow_dispatch" in triggers
        and job["runs-on"] == "macos-15-intel"
        and job["timeout-minutes"] == _MACHO_X86_64_DATA_FLOW_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_X86_64_DATA_FLOW_CASE_TIMEOUT_MINUTES
        and '--junitxml="${RUNNER_TEMP}/macho-x86-64-data-flow-native.xml"' in smoke["run"]
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and all(case in gate["run"] for case in required_cases)
        and all(token in gate["run"] for token in (".//failure", ".//error", ".//skipped", "duplicates"))
        and "len(cases) != len(required)" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-x86-64-data-flow-native.xml"
        and upload["with"]["if-no-files-found"] == "error"
        and upload["with"]["retention-days"] == _MACHO_X86_64_DATA_FLOW_ARTIFACT_RETENTION_DAYS
    )


def test_pe_armnt_thumb_api_hashing_gate_requires_exact_transaction_evidence() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["pe-armnt-thumb-api-hashing-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact PE ARMNT Thumb APIHashing cases")
    gate = next(step for step in steps if step["name"] == "Require exact PE ARMNT Thumb APIHashing evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE ARMNT Thumb APIHashing evidence")
    required_cases = (
        "test_pe_armnt_thumb_api_hashing_preserves_imported_call_observables",
        "test_pe_armnt_thumb_api_hashing_rejects_unproven_cave_without_writes",
        "test_pe_armnt_thumb_api_hashing_with_no_selected_apis_is_a_zero_candidate_noop",
        "test_pe_armnt_thumb_api_hashing_rolls_back_partial_writes[stub]",
        "test_pe_armnt_thumb_api_hashing_rolls_back_partial_writes[callsite]",
        "test_pe_armnt_thumb_api_hashing_rolls_back_validator_rejection",
        "test_pe_armnt_thumb_api_hashing_rolls_back_validator_exception",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARMNT_API_HASHING_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_ARMNT_API_HASHING_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "scripts/validate_junit_evidence.py" in gate["run"]
        and "--profile pe-armnt-thumb-api-hashing" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-armnt-thumb-api-hashing.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_arm32_thumb_short_jump_patching_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-arm32-thumb-short-jump-patching-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM32 Thumb ShortJumpPatching cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM32 Thumb ShortJumpPatching evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM32 Thumb ShortJumpPatching evidence")
    required_cases = (
        "test_macho_arm32_thumb_short_jump_patch_preserves_execution_and_mode",
        "test_macho_arm32_thumb_short_jump_rejects_bad_slack_and_missing_thumb_marker",
        "test_macho_arm32_thumb_short_jump_rejects_relocated_sections_without_writes",
        "test_macho_arm32_thumb_parser_rejects_commands_outside_declared_size",
        "test_macho_arm32_thumb_only_processes_thumb_marked_function_entries",
        "test_macho_arm32_thumb_probability_zero_is_full_image_noop",
        "test_macho_arm32_thumb_rejects_bad_slack_without_writes_and_records",
        "test_macho_arm32_thumb_partial_write_restores_full_image_and_records",
        "test_macho_arm32_thumb_validator_rejection_restores_full_image_and_records",
        "test_macho_arm32_thumb_validator_exception_restores_full_image_and_records",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_ARM32_SHORT_JUMP_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM32_SHORT_JUMP_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile macho-arm32-thumb-short-jump-patching" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm32-thumb-short-jump-patching.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_pe_arm64_import_obfuscation_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["pe-arm64-import-obfuscation-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact PE AArch64 ImportObfuscation cases")
    gate = next(step for step in steps if step["name"] == "Require exact PE AArch64 ImportObfuscation evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE AArch64 ImportObfuscation evidence")
    required_cases = (
        "test_pe_arm64_import_obfuscation_preserves_emulated_state",
        "test_pe_arm64_import_obfuscation_rejects_unguarded_cave_without_writes",
        "test_pe_arm64_import_obfuscation_probability_zero_is_full_image_noop",
        "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[stub]",
        "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[callsite]",
        "test_pe_arm64_import_obfuscation_validation_rejection_restores_full_image",
        "test_pe_arm64_import_obfuscation_validation_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARM64_IMPORT_OBFUSCATION_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_ARM64_IMPORT_OBFUSCATION_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile pe-arm64-import-obfuscation" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-arm64-import-obfuscation.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_arm32_polymorphic_engine_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-arm32-polymorphic-engine-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF ARM32 A32 PolymorphicEngine cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF ARM32 A32 PolymorphicEngine evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 PolymorphicEngine evidence")
    required_cases = (
        "test_elf_arm32_polymorphic_engine_pattern_profile_preserves_a32_observables",
        "test_elf_arm32_polymorphic_engine_disabled_profile_is_a_full_file_noop",
        "test_elf_arm32_polymorphic_engine_restores_partial_write_failure",
        "test_elf_arm32_polymorphic_engine_validator_rejection_restores_full_image",
        "test_elf_arm32_polymorphic_engine_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_POLYMORPHIC_ENGINE_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _ELF_ARM32_POLYMORPHIC_ENGINE_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile elf-arm32-polymorphic-engine" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-polymorphic-engine.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_elf_arm32_api_hashing_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["elf-arm32-api-hashing-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact ELF ARM32 A32 APIHashing cases")
    gate = next(step for step in steps if step["name"] == "Require exact ELF ARM32 A32 APIHashing evidence")
    upload = next(step for step in steps if step["name"] == "Upload ELF ARM32 A32 APIHashing evidence")
    required_cases = (
        "test_elf_arm32_a32_hash_dispatch_preserves_import_calls_and_arguments",
        "test_elf_arm32_a32_empty_api_selection_is_a_full_image_noop",
        "test_elf_arm32_a32_validation_failure_restores_dispatch_transaction[reject]",
        "test_elf_arm32_a32_validation_failure_restores_dispatch_transaction[raise]",
        "test_elf_arm32_rejects_non_jump_slot_imports_without_writes",
        "test_elf_arm32_rejects_plt_entry_that_targets_a_different_got_slot",
        "test_elf_arm32_rejects_position_independent_images_without_writes",
        "test_elf_arm32_resolves_radare2_address_bias_from_text_mapping",
        "test_elf_arm32_import_bounds_accepts_relative_and_preferred_radare2_addresses",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[False-cave]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[False-callsite]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[True-cave]",
        "test_elf_arm32_partial_write_rolls_back_or_aborts_save[True-callsite]",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _ELF_ARM32_API_HASHING_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _ELF_ARM32_API_HASHING_CASE_TIMEOUT_MINUTES
        and "clang lld" in " ".join(step.get("run", "") for step in steps)
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile elf-arm32-api-hashing" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/elf-arm32-api-hashing.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_arm32_api_hashing_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-arm32-api-hashing-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O ARM32 A32 APIHashing cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O ARM32 A32 APIHashing evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O ARM32 A32 APIHashing evidence")
    required_cases = (
        "test_macho_arm32_a32_api_hash_dispatch_preserves_calls_and_selects_imports",
        "test_macho_arm32_api_hashing_ignores_non_executable_import_xrefs",
        "test_macho_arm32_import_stub_accepts_radare2_address_domains",
        "test_macho_arm32_api_hash_branch_target_accepts_radare2_address_domains",
        "test_macho_arm32_api_hashing_failure_results_keep_architecture",
        "test_macho_arm32_api_hashing_rejects_unguarded_cave_without_writes",
        "test_macho_arm32_api_hashing_rejects_non_executable_macho_without_writes",
        "test_macho_arm32_api_hashing_empty_api_list_is_full_image_noop",
        "test_macho_arm32_api_hashing_partial_write_restores_full_image[dispatcher]",
        "test_macho_arm32_api_hashing_partial_write_restores_full_image[first-call]",
        "test_macho_arm32_api_hashing_partial_write_restores_full_image[second-call]",
        "test_macho_arm32_api_hashing_validator_rejection_restores_full_image",
        "test_macho_arm32_api_hashing_validator_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_ARM32_API_HASHING_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_ARM32_API_HASHING_CASE_TIMEOUT_MINUTES
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile macho-arm32-api-hashing" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-arm32-api-hashing.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_i386_api_hashing_has_an_exact_transaction_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-i386-api-hashing-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O i386 APIHashing cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O i386 APIHashing evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O i386 APIHashing evidence")
    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_I386_API_HASHING_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_I386_API_HASHING_CASE_TIMEOUT_MINUTES
        and "tests/integration/test_api_hashing_macho_i386.py" in smoke["run"]
        and "tests/unit/test_api_hashing_macho_i386_transaction.py" in smoke["run"]
        and gate["if"] == "always()"
        and "--profile macho-i386-api-hashing" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-i386-api-hashing.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_macho_self_modifying_code_has_an_exact_transaction_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["macho-self-modifying-code-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact Mach-O SelfModifyingCode cases")
    gate = next(step for step in steps if step["name"] == "Require exact Mach-O SelfModifyingCode evidence")
    upload = next(step for step in steps if step["name"] == "Upload Mach-O SelfModifyingCode evidence")
    required_modules = (
        "tests/integration/test_self_modifying_code_macho_x86_64.py",
        "tests/integration/test_self_modifying_code_macho_i386.py",
        "tests/integration/test_self_modifying_code_macho_arm64.py",
        "tests/integration/test_self_modifying_code_macho_arm32.py",
        "tests/integration/test_self_modifying_code_macho_transaction.py",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _MACHO_SELF_MODIFYING_CODE_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _MACHO_SELF_MODIFYING_CODE_CASE_TIMEOUT_MINUTES
        and all(module in smoke["run"] for module in required_modules)
        and gate["if"] == "always()"
        and "--profile macho-self-modifying-code" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/macho-self-modifying-code.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )


def test_pe_arm64_self_modifying_code_has_an_exact_emulator_gate() -> None:
    workflow = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "mutation-profile-emulator-evidence.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["pe-arm64-self-modifying-code-emulator"]
    steps = job["steps"]
    smoke = next(step for step in steps if step["name"] == "Run exact PE AArch64 SelfModifyingCode cases")
    gate = next(step for step in steps if step["name"] == "Require exact PE AArch64 SelfModifyingCode evidence")
    upload = next(step for step in steps if step["name"] == "Upload PE AArch64 SelfModifyingCode evidence")
    required_cases = (
        "test_pe_arm64_self_modifying_code_executes_equivalently_at_preferred_and_rebased_bases",
        "test_pe_arm64_self_modifying_code_rejects_missing_imports_without_writes",
        "test_pe_arm64_runtime_info_accepts_a_verified_radare2_rebased_address_domain",
        "test_pe_arm64_self_modifying_code_probability_zero_is_full_image_noop",
        "test_pe_arm64_self_modifying_code_rejects_unverified_analysis_base_without_writes",
        "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[decryptor cave]",
        "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[encrypted body]",
        "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[entry branch]",
        "test_pe_arm64_self_modifying_code_validation_rejection_restores_full_image",
        "test_pe_arm64_self_modifying_code_validation_exception_restores_full_image",
    )

    expect(
        job["runs-on"] == "ubuntu-24.04"
        and job["timeout-minutes"] == _PE_ARM64_SELF_MODIFYING_JOB_TIMEOUT_MINUTES
        and smoke["timeout-minutes"] == _PE_ARM64_SELF_MODIFYING_CASE_TIMEOUT_MINUTES
        and "lief" in " ".join(step.get("run", "") for step in steps)
        and all(case in smoke["run"] for case in required_cases)
        and gate["if"] == "always()"
        and "--profile pe-arm64-self-modifying-code" in gate["run"]
        and upload["if"] == "always()"
        and upload["with"]["path"] == "${{ runner.temp }}/pe-arm64-self-modifying-code.xml"
        and upload["with"]["if-no-files-found"] == "error"
    )
