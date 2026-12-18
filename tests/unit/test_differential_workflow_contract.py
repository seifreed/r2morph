"""Workflow contracts for reproducible differential evidence."""

import ast
import json
import re
from pathlib import Path

from scripts.platform_evidence import _REQUIRED_CASES
from scripts.protection_maturity_baseline import _DIFFERENTIAL_PLATFORM_GAP_SCOPE
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_REQUIRED_WHEEL_GATED_SMOKES = (
    "Run cross-format differential smoke",
    "Run composition regression smoke",
    "Run VM semantic regression smoke",
    "Run parser and rewriter fuzz smoke",
    "Run extended maturity pass smoke",
)
_FUZZ_VALIDATOR_COUNT = 2


def _workflow_step(workflow: str, name: str) -> str:
    start = workflow.index(f"      - name: {name}\n")
    following_step = workflow.find("\n      - name:", start + 1)
    return workflow[start:] if following_step < 0 else workflow[start:following_step]


def _case_modules(case: str) -> tuple[str, ...]:
    function_name = case.split("[", maxsplit=1)[0]
    definition = f"def {function_name}("
    return tuple(
        path.relative_to(_ROOT).as_posix()
        for path in (_ROOT / "tests" / "integration").rglob("*.py")
        if definition in path.read_text(encoding="utf-8")
    )


def test_workflow_explicit_pytest_node_ids_exist() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    node_ids = re.findall(r"(?m)^\s*(tests/[^\s]+\.py)::(test_[^\s\\]+)", workflow)
    missing = []

    for module, raw_name in node_ids:
        function_name = raw_name.split("[", maxsplit=1)[0]
        tree = ast.parse((_ROOT / module).read_text(encoding="utf-8"), filename=module)
        if not any(isinstance(node, ast.FunctionDef) and node.name == function_name for node in tree.body):
            missing.append(f"{module}::{raw_name}")

    expect(not missing, {"undefined_pytest_node_ids": missing})


def test_differential_smokes_require_successful_wheel_installation() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    wheel_build = _workflow_step(workflow, "Build and install package wheel")
    smoke_steps = tuple(_workflow_step(workflow, name) for name in _REQUIRED_WHEEL_GATED_SMOKES)
    required_condition = "steps.build_wheel.outcome == 'success'"

    expect("id: build_wheel" in wheel_build and all(required_condition in step for step in smoke_steps))


def test_platform_evidence_requirements_are_run_and_validated_by_each_runner() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    jobs = {
        "macos-arm64": (
            "Run native cross-platform differential smoke",
            "Validate native cross-platform differential evidence",
        ),
        "macos-x86-64": (
            "Run native x86-64 Mach-O differential smoke",
            "Validate native x86-64 Mach-O evidence",
        ),
        "windows-pe": (
            "Run Windows PE format differential smoke",
            "Validate Windows PE format differential evidence",
        ),
        "elf-arm64": ("Run native ELF ARM64 differential", "Validate native ELF ARM64 evidence"),
        "elf-x86-32": ("Run native ELF x86 32-bit differential", "Validate native ELF x86 32-bit evidence"),
        "elf-arm-32": ("Run ELF ARM32 QEMU user-mode differential", "Validate ELF ARM32 QEMU user-mode evidence"),
    }

    for platform, (smoke_name, validator_name) in jobs.items():
        smoke = _workflow_step(workflow, smoke_name)
        validator = _workflow_step(workflow, validator_name)
        cases = _REQUIRED_CASES[platform]
        undefined = [case for case in cases if not _case_modules(case)]
        missing_commands = [case for case in cases if not any(module in smoke for module in _case_modules(case))]
        contract_reference = (
            f"_REQUIRED_CASES['{platform}']" if platform == "windows-pe" else f'_REQUIRED_CASES["{platform}"]'
        )
        contract_check_present = contract_reference in validator and (
            "missing_contract_cases" in validator or "$contractRequired" in validator
        )
        missing_selectors = []
        if platform == "windows-pe":
            expression = smoke.split('-k "', maxsplit=1)[1].split('"', maxsplit=1)[0]
            selectors = expression.split(" or ")
            missing_selectors = [
                case
                for case in cases
                if not any(selector in case.split("[", maxsplit=1)[0].removeprefix("test_") for selector in selectors)
            ]

        expect(
            not undefined and not missing_commands and not missing_selectors and contract_check_present,
            {
                "platform": platform,
                "undefined_cases": undefined,
                "missing_commands": missing_commands,
                "missing_selectors": missing_selectors,
                "validator_uses_contract": contract_check_present,
            },
        )


def test_fixed_smokes_run_once_per_differential_campaign() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    once_condition = "matrix.fixture_shard == 0 && matrix.seed == 20260901"
    fixed_smokes = tuple(_workflow_step(workflow, name) for name in _REQUIRED_WHEEL_GATED_SMOKES[:-1])
    extended_smoke = _workflow_step(workflow, "Run extended maturity pass smoke")
    aggregator = workflow.split("- name: Merge and validate campaign evidence", maxsplit=1)[1]

    expect(
        all(once_condition in step for step in fixed_smokes)
        and once_condition not in extended_smoke
        and '"cross-format-reports",\n              10,' in aggregator
        and '"vm-semantic-reports", 56, expected_count=1' in aggregator
        and '"composition-reports", 47, expected_count=1' in aggregator
        and 'require_evidence_files("fuzz-reports", 1)' in aggregator
        and 'require_evidence_files("extended-maturity-reports", expected_shards)' in aggregator
    )


def test_differential_linux_runner_installs_gdb_for_crash_diagnostics() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    system_dependencies = _workflow_step(workflow, "Install system dependencies")

    expect("binutils gdb qemu-user" in system_dependencies)


def test_campaign_shard_validator_matches_declared_platform_gap_scope() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    validator = _workflow_step(workflow, "Validate differential campaign summary")
    expected_scope = json.dumps(_DIFFERENTIAL_PLATFORM_GAP_SCOPE)

    expect(
        f'if summary["platform_gap_scope"] != {expected_scope}:' in validator
        and 'key: value for key, value in summary["platform_gap_scope"].items() if value' in validator
    )


def test_macos_x86_64_differential_smoke_requires_block_reordering_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")

    expect(
        "test_x86_block_reordering_preserves_native_exit_code" in smoke
        and '"test_x86_block_reordering_preserves_native_exit_code"' in validator
    )


def test_macos_x86_64_differential_smoke_requires_stack_strings_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")
    case_name = "test_macho_x86_64_stack_strings_preserves_native_observables"

    expect(f"tests/integration/test_macho_x86_64_native.py::{case_name}" in smoke and f'"{case_name}"' in validator)


def test_macos_x86_64_differential_smoke_requires_short_jump_patching_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")
    case_name = "test_macho_x86_64_short_jump_patching_preserves_flags"

    expect(f"tests/integration/test_macho_x86_64_native.py::{case_name}" in smoke and f'"{case_name}"' in validator)


def test_macos_x86_64_differential_smoke_requires_all_declared_pass_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")
    required_cases = (
        "test_macho_x86_64_instruction_substitution_preserves_native_observables",
        "test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        "test_macho_x86_64_register_substitution_preserves_native_observables",
        "test_macho_x86_64_string_obfuscation_preserves_native_observables",
        "test_macho_x86_64_constant_unfolding_preserves_native_observables",
        "test_macho_x86_64_dead_code_injection_preserves_native_observables",
        "test_macho_x86_64_pattern_substitution_preserves_native_observables",
        "test_x86_mutation_sequence_preserves_native_exit_code",
        "test_x86_instruction_expansion_and_register_substitution_real",
        "test_x86_block_reordering_preserves_native_exit_code",
    )

    expect(all(case in smoke and f'"{case}"' in validator for case in required_cases))


def test_macos_arm64_differential_runs_full_macho_arm32_semantic_cases() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native cross-platform differential smoke")
    validator = _workflow_step(workflow, "Validate native cross-platform differential evidence")
    cases = (
        "test_macho_arm32_string_obfuscation_mutates_unreferenced_object_data",
        "test_macho_arm32_instruction_expansion_mutates_one_object_instruction",
        "test_macho_arm32_instruction_substitution_mutates_one_object_instruction",
        "test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout",
        "test_macho_arm32_register_substitution_mutates_one_object_instruction",
    )

    expect(
        "tests/integration/test_macho_32bit_string_obfuscation.py" in smoke
        and "tests/integration/test_macho_arm32_instruction_expansion.py" in smoke
        and "tests/integration/test_macho_arm32_instruction_substitution.py" in smoke
        and "tests/integration/test_macho_arm32_nop_insertion.py" in smoke
        and "tests/integration/test_macho_arm32_register_substitution.py" in smoke
        and all(f'"{case}"' in validator for case in cases)
    )


def test_macos_x86_64_differential_runs_full_macho_i386_semantic_cases() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")
    cases = (
        "test_macho_x86_string_obfuscation_mutates_unreferenced_object_data",
        "test_macho_x86_anti_disassembly_mutates_nop_padding_in_object",
        "test_macho_x86_dead_code_injection_replaces_only_object_padding",
        "test_macho_x86_instruction_substitution_mutates_one_object_instruction",
        "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout",
        "test_macho_x86_pattern_substitution_mutates_one_object_instruction",
        "test_macho_x86_register_substitution_mutates_one_object_instruction",
    )
    modules = (
        "test_macho_x86_anti_disassembly.py",
        "test_macho_x86_dead_code_injection.py",
        "test_macho_x86_instruction_substitution.py",
        "test_macho_x86_nop_insertion.py",
        "test_macho_x86_pattern_substitution.py",
        "test_macho_x86_register_substitution.py",
    )

    expect(
        "tests/integration/test_macho_32bit_string_obfuscation.py" in smoke
        and all(f"tests/integration/{module}" in smoke for module in modules)
        and all(case in validator for case in cases)
    )


def test_windows_pe_differential_smoke_requires_stack_strings_preview() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run Windows PE format differential smoke")
    validator = _workflow_step(workflow, "Validate Windows PE format differential evidence")
    case_name = "test_stack_strings_pe_x86_64_preserves_native_result"
    x86_case_name = "test_stack_strings_pe_x86_preserves_native_result"
    anti_disassembly_case_name = "test_anti_disassembly_pe_x86_preserves_native_result"
    anti_disassembly_x64_case_name = "test_anti_disassembly_pe_x86_64_preserves_native_result"
    data_flow_case_name = "test_data_flow_mutation_pe_x86_preserves_native_observables"
    data_flow_x64_case_name = "test_data_flow_mutation_pe_x86_64_preserves_native_observables"
    code_mobility_case_name = "test_code_mobility_pe_x86_preserves_native_observables"
    code_mobility_x64_case_name = "test_code_mobility_pe_x86_64_preserves_native_observables"
    x86_block_reordering = "test_pe_x86_block_reordering_preserves_native_observables"
    ia32_cases = (
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_pe_x86.exe]",
        "test_public_pass_probability_zero_is_full_image_noop",
        "test_public_pass_rejects_relocatable_or_referenced_cave_images[code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_after_trampoline_write_failure[code_virtualization_pe_x86.exe]",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_macho_i386]",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_elf_x86_32]",
        "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_pe_x86.exe]",
        "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_macho_i386]",
        "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_elf_x86_32]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_macho_i386]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_elf_x86_32]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_pe_x86.exe]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_macho_i386]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_elf_x86_32]",
    )

    expect(case_name in smoke and case_name.removeprefix("test_") in smoke.split("-k ", maxsplit=1)[1])
    expect(
        f'"{case_name}"' in validator
        and f'"{x86_case_name}"' in validator
        and f'"{anti_disassembly_case_name}"' in validator
        and f'"{anti_disassembly_x64_case_name}"' in validator
        and f'"{data_flow_case_name}"' in validator
        and f'"{data_flow_x64_case_name}"' in validator
        and '"test_short_jump_patching_pe_x86_64_preserves_flags"' in validator
        and '"test_tier1_pass_composition_pe_x86_64_preserves_native_execution"' in validator
        and "tier1_pass_composition_pe_x86_64_preserves_native_execution" in smoke.split("-k ", maxsplit=1)[1]
        and "foreach ($name in $required)" in validator
        and "$cases.Count -ne $required.Count" not in validator
        and all(f'"{case}"' in validator for case in ia32_cases)
        and "-4102]" not in validator
        and anti_disassembly_case_name in smoke
        and anti_disassembly_x64_case_name in smoke
        and data_flow_case_name in smoke
        and data_flow_x64_case_name in smoke
        and code_mobility_case_name in smoke
        and code_mobility_x64_case_name in smoke
    )
    expect(x86_block_reordering in smoke and f'"{x86_block_reordering}"' in validator)


def test_windows_pe_differential_smoke_requires_arm64_preview_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run Windows PE format differential smoke")
    validator = _workflow_step(workflow, "Validate Windows PE format differential evidence")
    cases = (
        "test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
        "test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics",
    )

    expect(
        all(case in smoke and case.removeprefix("test_") in smoke.split("-k ", maxsplit=1)[1] for case in cases)
        and all(f'"{case}"' in validator for case in cases)
        and "foreach ($name in $required)" in validator
        and "$cases.Count -ne $required.Count" not in validator
    )


def test_windows_pe_differential_smoke_requires_armnt_thumb_data_flow_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run Windows PE format differential smoke")
    validator = _workflow_step(workflow, "Validate Windows PE format differential evidence")
    case = "test_pe_armnt_thumb_data_flow_mutates_only_supported_leaf_and_preserves_abi"

    expect(
        f"test_data_flow_mutation_pe_arm32_thumb.py::{case}" in smoke
        and case.removeprefix("test_") in smoke.split("-k ", maxsplit=1)[1]
        and f'"{case}"' in validator
        and "foreach ($name in $required)" in validator
        and "$cases.Count -ne $required.Count" not in validator
    )


def test_windows_pe_differential_runs_full_armnt_thumb_semantic_cases() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run Windows PE format differential smoke")
    validator = _workflow_step(workflow, "Validate Windows PE format differential evidence")
    cases = (
        "test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop",
        "test_pe_arm32_instruction_substitution_replaces_only_thumb_nop",
        "test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image",
        "test_pe_arm32_register_substitution_renames_only_local_thumb_register",
        "test_pe_arm32_string_obfuscation_mutates_only_unreferenced_data",
        "test_pe_arm64_string_obfuscation_mutates_only_unreferenced_data",
    )

    expect(
        all(case.removeprefix("test_") in smoke.split("-k ", maxsplit=1)[1] for case in cases)
        and all(f'"{case}"' in validator for case in cases)
    )


def test_elf_arm_evidence_validators_require_declared_string_obfuscation() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    arm64 = _workflow_step(workflow, "Validate native ELF ARM64 evidence")
    arm32 = _workflow_step(workflow, "Validate ELF ARM32 QEMU user-mode evidence")

    expect(
        "test_elf_arm64_string_obfuscation_preserves_emulated_exit_code" in arm64
        and "test_elf_arm64_dead_code_injection_preserves_native_exit_code" in arm64
        and "test_elf_arm32_string_obfuscation_preserves_emulated_exit_code" in arm32
        and "test_elf_arm32_dead_code_injection_preserves_emulated_exit_code" in arm32
    )


def test_elf_x86_32_validator_requires_dead_code_injection_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    validator = _workflow_step(workflow, "Validate native ELF x86 32-bit evidence")

    expect(
        '"test_elf_x86_32_dead_code_injection_preserves_native_exit_code"' in validator
        and '"test_elf_x86_32_pattern_substitution_preserves_execution"' in validator
        and '"test_elf_x86_32_data_flow_mutation_preserves_execution"' in validator
        and '"test_elf_x86_32_anti_disassembly_preserves_exit_code"' in validator
        and '"test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code"' in validator
        and '"test_elf_x86_32_stack_strings_preserves_exit_code"' in validator
    )


def test_windows_pe_validator_requires_dead_code_injection_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    validator = _workflow_step(workflow, "Validate Windows PE format differential evidence")

    expect(
        '"test_dead_code_injection_pe_preserves_native_execution[x86-64]"' in validator
        and '"test_dead_code_injection_pe_preserves_native_execution[x86]"' in validator
        and '"test_pattern_substitution_pe_x86_64_preserves_native_observables"' in validator
        and '"test_data_flow_mutation_pe_x86_64_preserves_native_observables"' in validator
        and '"test_data_flow_mutation_pe_x86_preserves_native_observables"' in validator
    )


def test_macos_arm64_differential_requires_dead_code_injection_evidence() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native cross-platform differential smoke")
    validator = _workflow_step(workflow, "Validate native cross-platform differential evidence")

    expect(
        "tests/integration/test_macho_arm64_dead_code.py" in smoke
        and '"test_macho_arm64_dead_code_injection_preserves_native_observables"' in validator
    )


def test_macos_arm64_differential_installs_and_verifies_generated_fixture_toolchain() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    install = _workflow_step(workflow, "Install LLVM linkers for generated ARM64 fixtures")
    verify = _workflow_step(workflow, "Verify generated ARM64 fixture toolchain")
    validator = _workflow_step(workflow, "Validate native cross-platform differential evidence")

    expect(
        "brew install llvm lld" in install
        and '"$(brew --prefix llvm)/bin" >> "$GITHUB_PATH"' in install
        and '"$(brew --prefix lld)/bin" >> "$GITHUB_PATH"' in install
        and "for tool in clang ld64.lld lld-link r2; do" in verify
        and 'command -v "$tool"' in verify
        and all(f"{tool} --version" in verify for tool in ("clang", "ld64.lld", "lld-link"))
        and "r2 -v" in verify
        and 'if suite.findall(".//skipped")' in validator
    )


def test_macos_x86_64_differential_selects_required_macho_i386_virtualization_cases() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    smoke = _workflow_step(workflow, "Run native x86-64 Mach-O differential smoke")
    validator = _workflow_step(workflow, "Validate native x86-64 Mach-O evidence")
    cases = (
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_macho_i386]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_macho_i386]",
    )

    expect(all(case in smoke and case in validator for case in cases))


def test_full_differential_corpus_runs_on_schedule_or_manual_dispatch() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    triggers = workflow.split("jobs:", 1)[0]

    expect('"on":\n  schedule:' in triggers and "workflow_dispatch:" in triggers and "\n  push:" not in triggers)


def test_full_differential_gate_requires_applied_evidence_for_every_pass() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    run_step = _workflow_step(workflow, "Run full differential corpus")
    fixture_step = _workflow_step(workflow, "Build native CFF performance fixture")
    aggregate = _workflow_step(workflow, "Merge and validate campaign evidence")

    expect(
        "--require-complete-evidence" in run_step
        and "--require-applied" not in run_step
        and "tests/fixtures/control_flow_flattening_elf_x86_64_dispatcher.S" in fixture_step
        and "fixtures/dataset/elf_cff_native_dispatcher_x86_64" in fixture_step
        and "if unapplied_passes:" in aggregate
        and 'summary["passes_with_semantic_failures"]' in aggregate
        and 'summary["passes_with_runtime_observable_failures"]' in aggregate
    )


def test_differential_fuzz_validators_cover_high_level_rewriter_target() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")

    expect(workflow.count('"binary_rewriter_output": 2,') == _FUZZ_VALIDATOR_COUNT)
