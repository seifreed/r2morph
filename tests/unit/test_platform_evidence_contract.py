from __future__ import annotations

import ast
import json
from pathlib import Path

from scripts.platform_evidence import _PASS_CASES, _REQUIRED_CASES, summarize_platform_reports
from tests.utils.assertions import expect

_ROOT = Path(__file__).resolve().parents[2]
_CODE_VIRTUALIZATION_ID = "code-virtualization"
_PATTERN_SUBSTITUTION_ID = "pattern-substitution"


def test_platform_evidence_required_cases_reference_current_pytest_tests() -> None:
    integration_root = _ROOT / "tests" / "integration"
    test_names = {
        node.name
        for path in integration_root.rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
    }
    required_names = {case.split("[", maxsplit=1)[0] for cases in _REQUIRED_CASES.values() for case in cases}

    expect(not required_names - test_names, sorted(required_names - test_names))


def test_code_virtualization_evidence_uses_current_parametrized_node_ids() -> None:
    expected_cases = {
        "macos-x86-64": (
            "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_macho_i386]",
            "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_macho_i386]",
        ),
        "windows-pe": (
            "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_pe_x86.exe]",
            "test_public_pass_probability_zero_is_full_image_noop",
            "test_public_pass_rejects_relocatable_loader_targets[code_virtualization_pe_x86.exe]",
            "test_public_pass_rejects_relocatable_or_referenced_cave_images[code_virtualization_pe_x86.exe]",
            "test_public_pass_rolls_back_after_trampoline_write_failure[code_virtualization_pe_x86.exe]",
            "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_pe_x86.exe]",
            "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[raise-code_virtualization_pe_x86.exe]",
        ),
    }

    expect(
        all(case in _REQUIRED_CASES[platform] for platform, cases in expected_cases.items() for case in cases)
        and _PASS_CASES["macos-x86-64"]["CodeVirtualization (x86)"] == expected_cases["macos-x86-64"][0]
        and _PASS_CASES["windows-pe"]["CodeVirtualization (x86)"] == expected_cases["windows-pe"][0]
        and not any("-4102]" in case for cases in _REQUIRED_CASES.values() for case in cases)
    )


def _write_report(path: Path, case_names: str | tuple[str, ...], *, skipped: bool = False) -> None:
    skipped_node = "<skipped message='unavailable'/>" if skipped else ""
    names = (case_names,) if isinstance(case_names, str) else case_names
    cases = "".join(f"<testcase name='{name}'>{skipped_node}</testcase>" for name in names)
    path.write_text(
        f"<testsuite tests='{len(names)}'>{cases}</testsuite>",
        encoding="utf-8",
    )


def test_platform_evidence_reports_complete_and_incomplete_targets(tmp_path: Path) -> None:
    for platform_name in _REQUIRED_CASES:
        (tmp_path / platform_name).mkdir()
    _write_report(
        tmp_path / "macos-arm64" / "report.xml",
        _REQUIRED_CASES["macos-arm64"],
    )
    _write_report(
        tmp_path / "macos-x86-64" / "report.xml",
        _REQUIRED_CASES["macos-x86-64"],
    )
    _write_report(tmp_path / "windows-pe" / "report.xml", "test_pe_handler_checksum", skipped=True)
    _write_report(
        tmp_path / "elf-arm64" / "report.xml",
        _REQUIRED_CASES["elf-arm64"],
    )
    _write_report(
        tmp_path / "elf-x86-32" / "report.xml",
        _REQUIRED_CASES["elf-x86-32"],
    )
    _write_report(
        tmp_path / "elf-arm-32" / "report.xml",
        _REQUIRED_CASES["elf-arm-32"],
    )
    _write_report(
        tmp_path / "elf-x86-64" / "report.xml",
        _REQUIRED_CASES["elf-x86-64"],
    )
    _write_report(
        tmp_path / "windows-arm64-pe" / "report.xml",
        _REQUIRED_CASES["windows-arm64-pe"],
    )

    report = summarize_platform_reports(tmp_path)

    expect(
        report["summary"]["status"] == "incomplete"
        and report["platforms"]["macos-arm64"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["status"] == "incomplete"
        and report["platforms"]["macos-x86-64"]["status"] == "complete"
        and report["platforms"]["elf-x86-64"]["status"] == "complete"
        and report["platforms"]["windows-arm64-pe"]["status"] == "complete"
        and report["summary"]["incomplete_platforms"] == ["windows-pe"]
    )


def test_platform_evidence_publishes_pass_level_status(tmp_path: Path) -> None:
    for platform_name, required_cases in _REQUIRED_CASES.items():
        platform_dir = tmp_path / platform_name
        platform_dir.mkdir()
        _write_report(platform_dir / "report.xml", required_cases)

    workflow_run = {"run_id": 42, "run_attempt": 3, "source_sha": "a" * 40}
    report = summarize_platform_reports(tmp_path, workflow_run)

    expect(
        report["summary"]["status"] == "complete"
        and report["workflow_run"] == workflow_run
        and all(
            row["status"] == "complete"
            for platform in report["platforms"].values()
            for row in platform["pass_evidence"].values()
        )
        and set(report["platforms"]["elf-arm64"]["pass_evidence"]) == set(_PASS_CASES["elf-arm64"])
        and report["platforms"]["macos-arm64"]["pass_evidence"]["Composition"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["NopInsertion (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["CodeVirtualization (ARM)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["StackStrings (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["BlockReordering (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["OpaquePredicates (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["OpaquePredicates"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["ControlFlowFlattening (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["ControlFlowFlattening"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["PolymorphicEngine"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["PolymorphicEngine (x86)"]["status"] == "complete"
        and report["platforms"]["windows-pe"]["pass_evidence"]["ImportObfuscation"]["required_case"]
        == "test_import_obfuscation_pe_x86_64_preserves_native_output"
        and report["platforms"]["windows-pe"]["pass_evidence"]["ImportObfuscation (x86)"]["required_case"]
        == "test_import_obfuscation_pe_x86_preserves_native_output"
        and report["platforms"]["windows-pe"]["pass_evidence"]["SelfModifyingCode (x86)"]["required_case"]
        == "test_pe_x86_self_modifying_code_preserves_native_result"
        and report["platforms"]["windows-pe"]["pass_evidence"]["SelfModifyingCode"]["required_case"]
        == "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds"
        and all(
            report["platforms"]["windows-pe"]["pass_evidence"][f"{name} (x86)"]["status"] == "complete"
            for name in ("InstructionSubstitution", "RegisterSubstitution", "InstructionExpansion", "ConstantUnfolding")
        )
        and report["platforms"]["elf-arm64"]["pass_evidence"]["Composition"]["status"] == "complete"
        and report["platforms"]["elf-arm-32"]["pass_evidence"]["Composition"]["status"] == "complete"
        and report["platforms"]["elf-x86-32"]["pass_evidence"]["Composition"]["status"] == "complete"
        and report["platforms"]["elf-x86-32"]["pass_evidence"]["PatternSubstitution"]["status"] == "complete"
        and report["platforms"]["elf-x86-32"]["pass_evidence"]["OpaquePredicates"]["status"] == "complete"
        and report["platforms"]["elf-x86-64"]["pass_evidence"]["StringObfuscation"]["status"] == "complete"
        and report["platforms"]["windows-arm64-pe"]["pass_evidence"]["ConstantUnfolding"]["status"] == "complete"
    )


def test_platform_evidence_uses_native_composition_contracts() -> None:
    expect(
        {platform: _PASS_CASES[platform]["Composition"] for platform in ("elf-arm64", "elf-x86-32", "elf-arm-32")}
        == {
            "elf-arm64": "test_elf_arm64_complex_pass_sequence_preserves_native_exit_code",
            "elf-x86-32": "test_elf_x86_32_complex_pass_sequence_preserves_native_exit_code",
            "elf-arm-32": "test_elf_arm32_complex_pass_sequence_preserves_emulated_exit_code",
        }
    )


def test_macos_arm64_evidence_maps_arm64_string_obfuscation() -> None:
    expect(
        _PASS_CASES["macos-arm64"]["StringObfuscation"]
        == "test_macho_arm64_string_obfuscation_preserves_native_observables"
        and _PASS_CASES["macos-arm64"]["DeadCodeInjection"]
        == "test_macho_arm64_dead_code_injection_preserves_native_observables"
        and "test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout"
        in _REQUIRED_CASES["macos-arm64"]
        and "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout" in _REQUIRED_CASES["macos-arm64"]
        and _PASS_CASES["macos-arm64"]["NopInsertion (x86)"]
        == "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout"
        and _PASS_CASES["macos-arm64"]["PatternSubstitution (AArch64)"]
        == "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state"
        and _PASS_CASES["macos-arm64"]["StackStrings (AArch64)"]
        == "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result"
        and _PASS_CASES["macos-arm64"]["PatternSubstitution (AArch64)"] in _REQUIRED_CASES["macos-arm64"]
        and _PASS_CASES["macos-arm64"]["StackStrings (AArch64)"] in _REQUIRED_CASES["macos-arm64"]
        and "test_macho_arm64_api_hashing_rejects_non_call_reference_without_changes" in _REQUIRED_CASES["macos-arm64"]
        and _PASS_CASES["macos-arm64"]["OpaquePredicates (AArch64)"]
        == "test_macho_arm64_opaque_predicates_preserve_emulated_observables"
        and _PASS_CASES["macos-arm64"]["OpaquePredicates (AArch64)"] in _REQUIRED_CASES["macos-arm64"]
    )


def test_macho_arm64_opaque_predicate_is_required_by_platform_workflow() -> None:
    workflow = Path(".github/workflows/differential-corpus.yml").read_text(encoding="utf-8")
    smoke = workflow.split("  cross-platform-differential:\n", maxsplit=1)[1].split(
        "  cross-platform-differential-macos-x86-64:", maxsplit=1
    )[0]
    expect(
        "tests/integration/test_macho_arm64_opaque_predicates.py" in smoke
        and "test_macho_arm64_opaque_predicates_preserve_emulated_observables" in smoke
    )


def test_macos_x86_64_evidence_requires_native_macho_substitution() -> None:
    case_name = "test_macho_x86_64_instruction_substitution_preserves_native_observables"
    expect(
        case_name in _REQUIRED_CASES["macos-x86-64"]
        and _PASS_CASES["macos-x86-64"]["InstructionSubstitution"] == case_name
    )


def test_macos_x86_64_evidence_requires_native_api_hashing() -> None:
    case_name = "test_macho_x86_64_api_hashing_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"])
    expect(_PASS_CASES["macos-x86-64"]["APIHashing"] == case_name)


def test_elf_x86_32_evidence_requires_real_api_hashing_import() -> None:
    case_name = "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables"
    expect(case_name in _REQUIRED_CASES["elf-x86-32"])
    expect(_PASS_CASES["elf-x86-32"]["APIHashing"] == case_name)


def test_elf_x86_32_evidence_requires_real_import_obfuscation_import() -> None:
    case_name = "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables"
    expect(case_name in _REQUIRED_CASES["elf-x86-32"])
    expect(_PASS_CASES["elf-x86-32"]["ImportObfuscation"] == case_name)


def test_elf_x86_32_platform_evidence_requires_native_compatibility_execution() -> None:
    workflow = Path(".github/workflows/differential-corpus.yml").read_text(encoding="utf-8")
    native_step = workflow.split("      - name: Run native ELF x86 32-bit differential\n", maxsplit=1)[1].split(
        "      - name:", maxsplit=1
    )[0]
    expect('R2MORPH_REQUIRE_NATIVE_ELF_X86_32: "1"' in native_step)


def test_macos_x86_64_evidence_requires_native_import_obfuscation() -> None:
    case_name = "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"])
    expect(_PASS_CASES["macos-x86-64"]["ImportObfuscation"] == case_name)


def test_windows_pe_evidence_requires_native_api_hashing() -> None:
    case_name = "test_api_hashing_pe_x86_64_preserves_native_execution"
    kernel32_case_name = "test_api_hashing_pe_x86_64_resolves_kernel32_exports"
    x86_case_name = "test_api_hashing_pe_x86_preserves_native_execution"
    x86_iat_case_name = "test_api_hashing_pe_x86_direct_iat_fallback_preserves_native_execution"
    expect(
        case_name in _REQUIRED_CASES["windows-pe"]
        and kernel32_case_name in _REQUIRED_CASES["windows-pe"]
        and x86_case_name in _REQUIRED_CASES["windows-pe"]
        and x86_iat_case_name in _REQUIRED_CASES["windows-pe"]
    )
    expect(
        _PASS_CASES["windows-pe"]["APIHashing"] == case_name
        and _PASS_CASES["windows-pe"]["APIHashing (Kernel32; all hash algorithms)"] == kernel32_case_name
        and _PASS_CASES["windows-pe"]["APIHashing (x86)"] == x86_iat_case_name
    )


def test_windows_pe_evidence_requires_arm64_opaque_predicates_preview() -> None:
    case_name = "test_pe_arm64_opaque_predicates_preserve_emulated_observables"
    expect(
        case_name in _REQUIRED_CASES["windows-pe"]
        and _PASS_CASES["windows-pe"]["OpaquePredicates (AArch64)"] == case_name
    )


def test_windows_pe_evidence_requires_arm64_short_jump_preview() -> None:
    case_name = "test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics"
    expect(
        case_name in _REQUIRED_CASES["windows-pe"]
        and _PASS_CASES["windows-pe"]["ShortJumpPatching (AArch64)"] == case_name
    )


def test_windows_pe_evidence_requires_native_self_modifying_code_for_both_architectures() -> None:
    x64 = "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds"
    x86 = "test_pe_x86_self_modifying_code_preserves_native_result"
    expect(x64 in _REQUIRED_CASES["windows-pe"] and x86 in _REQUIRED_CASES["windows-pe"])
    expect(_PASS_CASES["windows-pe"]["SelfModifyingCode"] == x64)
    expect(_PASS_CASES["windows-pe"]["SelfModifyingCode (x86)"] == x86)


def test_windows_pe_smoke_requires_each_api_hashing_architecture_once() -> None:
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "differential-corpus.yml"
    text = workflow.read_text(encoding="utf-8")
    windows_pe = text.split("Validate Windows PE format differential evidence", maxsplit=1)[1]
    required_block = windows_pe.split("$required = @(", maxsplit=1)[1].split("\n          )", maxsplit=1)[0]
    api_cases = (
        "test_api_hashing_pe_x86_64_preserves_native_execution",
        "test_api_hashing_pe_x86_64_resolves_kernel32_exports",
        "test_api_hashing_pe_x86_preserves_native_execution",
        "test_api_hashing_pe_x86_direct_iat_fallback_preserves_native_execution",
    )
    for case_name in api_cases:
        expect(required_block.count(f'"{case_name}"') == 1)


def test_windows_pe_smoke_executes_required_x64_instruction_substitution_case() -> None:
    case_name = "test_instruction_substitution_pe_x86_64_preserves_native_execution"
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "differential-corpus.yml"
    text = workflow.read_text(encoding="utf-8")
    windows_pe = text.split("  cross-platform-format-windows:", maxsplit=1)[1].split("  elf-arm64-native:", maxsplit=1)[
        0
    ]
    smoke = windows_pe.split("Run Windows PE format differential smoke", maxsplit=1)[1].split(
        "Validate Windows PE format differential evidence", maxsplit=1
    )[0]
    expect(f"::{case_name} `" in smoke)
    keyword_filter = smoke.split('-k "', maxsplit=1)[1].split('"', maxsplit=1)[0]
    expect(case_name.removeprefix("test_") in keyword_filter)


def test_windows_pe_smoke_selects_kernel32_hash_algorithm_fixture() -> None:
    case_name = "test_api_hashing_pe_x86_64_resolves_kernel32_exports"
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "differential-corpus.yml"
    text = workflow.read_text(encoding="utf-8")
    windows_pe = text.split("  cross-platform-format-windows:", maxsplit=1)[1].split("  elf-arm64-native:", maxsplit=1)[
        0
    ]
    smoke = windows_pe.split("Run Windows PE format differential smoke", maxsplit=1)[1].split(
        "Validate Windows PE format differential evidence", maxsplit=1
    )[0]
    expect(f"::{case_name} `" in smoke)
    keyword_filter = smoke.split('-k "', maxsplit=1)[1].split('"', maxsplit=1)[0]
    expect(case_name.removeprefix("test_") in keyword_filter)


def test_windows_pe_smoke_checks_required_cases_without_a_fixed_total() -> None:
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "differential-corpus.yml"
    text = workflow.read_text(encoding="utf-8")
    windows_pe = text.split("  cross-platform-format-windows:", maxsplit=1)[1].split("  elf-arm64-native:", maxsplit=1)[
        0
    ]
    validation = windows_pe.split("Validate Windows PE format differential evidence", maxsplit=1)[1].split(
        "Upload Windows PE differential evidence", maxsplit=1
    )[0]
    expect("foreach ($name in $required)" in validation)
    expect("$cases.Count -ne $required.Count" not in validation)
    expect('$caseName.StartsWith("$name["' in validation)


def test_windows_pe_smoke_runs_its_required_virtualization_cases() -> None:
    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "differential-corpus.yml"
    text = workflow.read_text(encoding="utf-8")
    smoke = text.split("- name: Run Windows PE format differential smoke", maxsplit=1)[1].split(
        "- name: Validate Windows PE format differential evidence", maxsplit=1
    )[0]
    expected_cases = (
        "test_public_pass_probability_zero_is_full_image_noop",
        "test_public_pass_rejects_relocatable_or_referenced_cave_images",
        "test_public_pass_rolls_back_after_trampoline_write_failure",
    )

    expect(
        "tests/integration/test_code_virtualization_x86_32_backend.py" in smoke
        and all(case.removeprefix("test_") in smoke for case in expected_cases)
    )


def test_windows_arm64_native_nop_evidence_requires_both_fixture_cases() -> None:
    expected_cases = {
        "test_pe_arm64_nop_insertion_preserves_native_exit_code[rdata-self-move]",
        "test_pe_arm64_nop_insertion_preserves_native_exit_code[nop-and-multiple-self-moves]",
    }

    expect(expected_cases <= set(_REQUIRED_CASES["windows-arm64-pe"]))


def test_windows_arm64_register_evidence_requires_both_fixture_cases() -> None:
    expected_cases = {
        "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_string_obfuscation]",
        "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_dead_code]",
    }

    expect(expected_cases <= set(_REQUIRED_CASES["windows-arm64-pe"]))


def test_elf_arm32_short_jump_gate_uses_existing_regression_names() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    fixture_tests = (_ROOT / "tests" / "integration" / "test_short_jump_patching_elf_arm32_a32.py").read_text(
        encoding="utf-8"
    )
    expected_cases = (
        "test_elf_arm32_probability_zero_is_full_image_noop",
        "test_elf_arm32_validator_rejection_restores_full_image",
        "test_elf_arm32_validator_exception_restores_full_image",
    )

    expect(all(case in workflow and case in fixture_tests for case in expected_cases))


def test_macos_x86_64_evidence_requires_native_macho_register_substitution() -> None:
    case_name = "test_macho_x86_64_register_substitution_preserves_native_observables"
    expect(
        case_name in _REQUIRED_CASES["macos-x86-64"]
        and _PASS_CASES["macos-x86-64"]["RegisterSubstitution"] == case_name
    )


def test_macos_x86_64_evidence_requires_native_anti_disassembly() -> None:
    case_name = "test_macho_x86_64_anti_disassembly_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"] and _PASS_CASES["macos-x86-64"]["AntiDisassembly"] == case_name)


def test_macos_x86_64_evidence_requires_native_opaque_predicates() -> None:
    case_name = "test_macho_x86_64_opaque_predicates_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"])
    expect(_PASS_CASES["macos-x86-64"]["OpaquePredicates"] == case_name)


def test_macos_x86_64_evidence_requires_native_control_flow_flattening() -> None:
    case_name = "test_macho_x86_64_control_flow_flattening_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"])
    expect(_PASS_CASES["macos-x86-64"]["ControlFlowFlattening"] == case_name)


def test_macos_x86_64_evidence_requires_native_block_reordering() -> None:
    case_name = "test_x86_block_reordering_preserves_native_exit_code"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"] and _PASS_CASES["macos-x86-64"]["BlockReordering"] == case_name)


def test_macos_x86_64_evidence_requires_native_pattern_substitution() -> None:
    case_name = "test_macho_x86_64_pattern_substitution_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"])
    expect(_PASS_CASES["macos-x86-64"]["PatternSubstitution"] == case_name)


def test_macos_x86_64_evidence_requires_native_stack_strings() -> None:
    case_name = "test_macho_x86_64_stack_strings_preserves_native_observables"
    expect(case_name in _REQUIRED_CASES["macos-x86-64"] and _PASS_CASES["macos-x86-64"]["StackStrings"] == case_name)


def test_macos_arm64_evidence_requires_synthetic_macho_arm32_self_modifying_preview() -> None:
    case_name = "test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks"
    expect(case_name in _REQUIRED_CASES["macos-arm64"])
    expect(_PASS_CASES["macos-arm64"]["SelfModifyingCode (ARM)"] == case_name)


def test_new_platform_cells_have_exact_workflow_selectors_and_aggregate_artifacts() -> None:
    workflow = (_ROOT / ".github" / "workflows" / "differential-corpus.yml").read_text(encoding="utf-8")
    macos_arm64 = workflow.split("  cross-platform-differential:\n", maxsplit=1)[1].split(
        "  cross-platform-differential-macos-x86-64:", maxsplit=1
    )[0]
    macos_x86 = workflow.split("  cross-platform-differential-macos-x86-64:", maxsplit=1)[1].split(
        "  cross-platform-format-windows:", maxsplit=1
    )[0]
    windows_pe = workflow.split("  cross-platform-format-windows:", maxsplit=1)[1].split(
        "  elf-arm64-native:", maxsplit=1
    )[0]
    elf_x86_64 = workflow.split("  elf-x86-64-native:", maxsplit=1)[1].split("  windows-arm64-pe-native:", maxsplit=1)[
        0
    ]
    windows_arm64 = workflow.split("  windows-arm64-pe-native:", maxsplit=1)[1].split(
        "  aggregate-platform-differential:", maxsplit=1
    )[0]
    windows_arm64_native_only = (
        "test_pe_arm64_nop_insertion_preserves_native_exit_code",
        "test_pe_arm64_instruction_substitution_preserves_native_exit_code",
        "test_pe_arm64_register_substitution_preserves_native_exit_code",
        "test_pe_arm64_instruction_expansion_preserves_native_exit_code",
        "test_pe_arm64_dead_code_injection_preserves_native_exit_code",
        "test_pe_arm64_constant_unfolding_preserves_native_exit_code",
    )

    expect(
        all(case in macos_arm64 for case in _REQUIRED_CASES["macos-arm64"][-15:])
        and all(case in macos_x86 for case in _REQUIRED_CASES["macos-x86-64"][-14:])
        and all(case in windows_pe for case in _REQUIRED_CASES["windows-pe"][-26:])
        and all(case in elf_x86_64 for case in _REQUIRED_CASES["elf-x86-64"])
        and all(case.split("[", maxsplit=1)[0] in windows_arm64 for case in _REQUIRED_CASES["windows-arm64-pe"])
        and all(case not in windows_pe for case in windows_arm64_native_only)
        and all(case in windows_arm64 for case in windows_arm64_native_only)
        and "elf-x86-64-native" in workflow
        and "windows-arm64-pe-native" in workflow
        and "platform-evidence/elf-x86-64" in workflow
        and "platform-evidence/windows-arm64-pe" in workflow
    )


def test_platform_evidence_rejects_report_missing_required_case(tmp_path: Path) -> None:
    for platform_name in _REQUIRED_CASES:
        (tmp_path / platform_name).mkdir()
    _write_report(
        tmp_path / "macos-arm64" / "report.xml",
        _REQUIRED_CASES["macos-arm64"][:-1],
    )

    _write_report(tmp_path / "windows-pe" / "report.xml", _REQUIRED_CASES["windows-pe"])
    _write_report(tmp_path / "elf-arm64" / "report.xml", _REQUIRED_CASES["elf-arm64"])

    report = summarize_platform_reports(tmp_path)

    expect(
        report["platforms"]["macos-arm64"]["status"] == "incomplete"
        and report["platforms"]["macos-arm64"]["missing_required_cases"] == [_REQUIRED_CASES["macos-arm64"][-1]]
    )


def test_macos_x86_64_pass_evidence_covers_every_declared_experimental_pass() -> None:
    expect(
        set(_PASS_CASES["macos-x86-64"])
        == {
            "CodeVirtualization",
            "CodeVirtualization (x86)",
            "APIHashing",
            "ImportObfuscation",
            "DataFlowMutation",
            "InstructionSubstitution",
            "RegisterSubstitution",
            "StringObfuscation",
            "ConstantUnfolding",
            "DeadCodeInjection",
            "NopInsertion",
            "InstructionExpansion",
            "BlockReordering",
            "PatternSubstitution",
            "StackStrings",
            "AntiDisassembly",
            "OpaquePredicates",
            "ControlFlowFlattening",
            "ShortJumpPatching",
            "FunctionOutlining",
            "CodeMobility",
            "PolymorphicEngine",
            "SelfModifyingCode",
            "InstructionExpansion (x86)",
            "BlockReordering (x86)",
            "ControlFlowFlattening (x86)",
            "OpaquePredicates (x86)",
            "DataFlowMutation (x86)",
            "ShortJumpPatching (x86)",
            "ConstantUnfolding (x86)",
            "CodeMobility (x86)",
            "FunctionOutlining (x86)",
            "APIHashing (x86)",
            "ImportObfuscation (x86)",
            "SelfModifyingCode (x86)",
            "StackStrings (x86)",
            "PolymorphicEngine (x86)",
        }
        and set(_PASS_CASES["macos-x86-64"].values()) <= set(_REQUIRED_CASES["macos-x86-64"])
    )


def test_platform_pass_evidence_maps_remaining_declared_cells() -> None:
    expect(
        _PASS_CASES["macos-arm64"]["StringObfuscation"]
        == "test_macho_arm64_string_obfuscation_preserves_native_observables"
        and _PASS_CASES["elf-arm64"]["StringObfuscation"]
        == "test_elf_arm64_string_obfuscation_preserves_emulated_exit_code"
        and _PASS_CASES["elf-arm64"]["DeadCodeInjection"]
        == "test_elf_arm64_dead_code_injection_preserves_native_exit_code"
        and _PASS_CASES["elf-arm-32"]["StringObfuscation"]
        == "test_elf_arm32_string_obfuscation_preserves_emulated_exit_code"
        and _PASS_CASES["elf-arm-32"]["DeadCodeInjection"]
        == "test_elf_arm32_dead_code_injection_preserves_emulated_exit_code"
        and _PASS_CASES["elf-x86-32"]["BlockReordering"] == "test_elf_x86_32_block_reordering_preserves_execution"
        and _PASS_CASES["elf-x86-32"]["PatternSubstitution"]
        == "test_elf_x86_32_pattern_substitution_preserves_execution"
        and _PASS_CASES["elf-x86-32"]["DataFlowMutation"] == "test_elf_x86_32_data_flow_mutation_preserves_execution"
        and _PASS_CASES["elf-x86-32"]["AntiDisassembly"] == "test_elf_x86_32_anti_disassembly_preserves_exit_code"
        and _PASS_CASES["elf-x86-32"]["ShortJumpPatching"]
        == "test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code"
        and _PASS_CASES["elf-x86-32"]["StackStrings"] == "test_elf_x86_32_stack_strings_preserves_exit_code"
        and _PASS_CASES["elf-x86-32"]["DeadCodeInjection"]
        == "test_elf_x86_32_dead_code_injection_preserves_native_exit_code"
        and _PASS_CASES["elf-arm64"]["CodeMobility"] == "test_elf_arm64_code_mobility_preserves_full_emulated_state"
        and _PASS_CASES["elf-arm64"]["ShortJumpPatching"]
        == "test_elf_aarch64_short_jump_patching_preserves_full_emulated_state"
        and _PASS_CASES["elf-arm64"]["FunctionOutlining"]
        == "test_elf_aarch64_function_outlining_preserves_full_emulated_state"
        and _PASS_CASES["elf-arm64"]["APIHashing"]
        == "test_elf_aarch64_api_hashing_preserves_plt_observables_and_hash_marker"
        and _PASS_CASES["elf-arm-32"]["BlockReordering"]
        == "test_elf_arm32_a32_reordering_preserves_full_emulated_state"
        and _PASS_CASES["elf-arm-32"]["OpaquePredicates"]
        == "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state"
        and _PASS_CASES["elf-arm-32"]["ShortJumpPatching"]
        == "test_elf_arm32_a32_short_jump_patch_preserves_condition_and_state"
        and _PASS_CASES["elf-arm-32"]["CodeVirtualization"]
        == "test_elf_arm32_a32_vm_preview_preserves_leaf_semantics_under_unicorn"
        and _PASS_CASES["windows-pe"]["BlockReordering"]
        == "test_pe_x86_64_block_reordering_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["StringObfuscation (x86)"]
        == "test_string_obfuscation_pe_x86_preserves_native_execution"
        and _PASS_CASES["windows-pe"]["StackStrings"] == "test_stack_strings_pe_x86_64_preserves_native_result"
        and _PASS_CASES["windows-pe"]["StackStrings (x86)"] == "test_stack_strings_pe_x86_preserves_native_result"
        and _PASS_CASES["windows-pe"]["AntiDisassembly (x86)"] == "test_anti_disassembly_pe_x86_preserves_native_result"
        and _PASS_CASES["windows-pe"]["AntiDisassembly"] == "test_anti_disassembly_pe_x86_64_preserves_native_result"
        and _PASS_CASES["windows-pe"]["DeadCodeInjection"]
        == "test_dead_code_injection_pe_preserves_native_execution[x86-64]"
        and _PASS_CASES["windows-pe"]["DeadCodeInjection (x86)"]
        == "test_dead_code_injection_pe_preserves_native_execution[x86]"
        and _PASS_CASES["windows-pe"]["PatternSubstitution"]
        == "test_pattern_substitution_pe_x86_64_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["PatternSubstitution (x86)"]
        == "test_pattern_substitution_pe_x86_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["DataFlowMutation"]
        == "test_data_flow_mutation_pe_x86_64_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["DataFlowMutation (x86)"]
        == "test_data_flow_mutation_pe_x86_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["OpaquePredicates (x86)"]
        == "test_opaque_predicates_pe_x86_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["OpaquePredicates"]
        == "test_opaque_predicates_pe_x86_64_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["ControlFlowFlattening (x86)"]
        == "test_control_flow_flattening_pe_x86_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["ControlFlowFlattening"]
        == "test_control_flow_flattening_pe_x86_64_preserves_native_observables"
        and _PASS_CASES["windows-pe"]["PolymorphicEngine"]
        == "test_polymorphic_engine_pe_x86_64_preserves_native_execution"
        and _PASS_CASES["windows-pe"]["PolymorphicEngine (x86)"]
        == "test_polymorphic_engine_pe_x86_preserves_native_execution"
        and _PASS_CASES["windows-pe"]["SelfModifyingCode (x86)"]
        == "test_pe_x86_self_modifying_code_preserves_native_result"
        and _PASS_CASES["windows-pe"]["SelfModifyingCode"]
        == "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds"
    )


def test_every_declared_nonofficial_cell_has_required_pass_evidence() -> None:
    root = Path(__file__).resolve().parents[2]
    matrix = json.loads((root / "docs/support-matrix.json").read_text(encoding="utf-8"))
    targets = {
        "macos-arm64": ("Mach-O", "AArch64"),
        "macos-x86-64": ("Mach-O", "x86-64"),
        "windows-pe": ("PE", None),
        "elf-arm64": ("ELF", "AArch64"),
        "elf-x86-32": ("ELF", "x86"),
        "elf-arm-32": ("ELF", "ARM"),
    }
    pass_names = {
        "DataFlowMutation": "data-flow-mutation",
        "NopInsertion": "nop",
        "InstructionSubstitution": "substitute",
        "RegisterSubstitution": "register",
        "InstructionExpansion": "instruction-expansion",
        "BlockReordering": "block-reordering",
        "DeadCodeInjection": "dead-code-injection",
        "ConstantUnfolding": "constant-unfolding",
        "PatternSubstitution": "pattern-substitution",
        "StackStrings": "stack-strings",
        "AntiDisassembly": "anti-disassembly",
        "StringObfuscation": "string-obfuscation",
        "ShortJumpPatching": "short-jump-patching",
        "OpaquePredicates": "opaque-predicates",
        "APIHashing": "api-hashing",
        "CodeMobility": "code-mobility",
        "FunctionOutlining": "function-outlining",
        "PolymorphicEngine": "polymorphic-engine",
        "ImportObfuscation": "import-obfuscation",
        "SelfModifyingCode": "self-modifying-code",
        "ControlFlowFlattening": "control-flow-flattening",
        "CodeVirtualization": "code-virtualization",
    }
    cells = matrix["matrix"]["cells"]
    mapped: set[tuple[str, str, str]] = set()
    unrequired: list[str] = []

    for platform, (file_format, architecture) in targets.items():
        for label, case_name in _PASS_CASES[platform].items():
            if label == "Composition":
                continue
            x86_cell = label.endswith(" (x86)")
            arm64_cell = label.endswith(" (AArch64)")
            arm_cell = label.endswith(" (ARM)")
            arm32_cell = label.endswith(" (ARM32)")
            armnt_cell = label.endswith(" (ARMNT)")
            pe_arm64_cell = label.endswith(" (PE AArch64)")
            macho_arm64_cell = label.endswith(" (Mach-O AArch64)")
            macho_arm_cell = label.endswith(" (Mach-O ARM32/A32)")
            pass_label = (
                label.removesuffix(" (PE AArch64)")
                .removesuffix(" (Kernel32; all hash algorithms)")
                .removesuffix(" (Mach-O AArch64)")
                .removesuffix(" (Mach-O ARM32/A32)")
                .removesuffix(" (ARM32)")
                .removesuffix(" (ARMNT)")
                .removesuffix(" (x86)")
                .removesuffix(" (AArch64)")
                .removesuffix(" (ARM)")
            )
            pass_name = pass_names.get(pass_label)
            pass_format = (
                "PE"
                if pe_arm64_cell or armnt_cell
                else "Mach-O" if macho_arm64_cell or macho_arm_cell or arm32_cell else file_format
            )
            pass_architecture = (
                "AArch64"
                if arm64_cell or platform == "windows-arm64-pe"
                else (
                    "ARM"
                    if arm_cell or macho_arm_cell or arm32_cell or armnt_cell
                    else "x86" if x86_cell else (architecture or "x86-64")
                )
            )
            if pass_name is None or case_name not in _REQUIRED_CASES[platform]:
                unrequired.append(f"{platform}:{label}")
                continue
            mapped.add((pass_format, pass_architecture, pass_name))

    expected: set[tuple[str, str, str]] = set()
    for cell in cells:
        target = (cell["format"], cell["architecture"])
        if cell["declared_support"] and (
            target in {target for target in targets.values() if target[1] is not None}
            or (cell["format"] == "PE" and cell["architecture"] in {"x86", "x86-64"})
            or (cell["pass"] == _CODE_VIRTUALIZATION_ID and cell["format"] == "PE" and cell["architecture"] == "ARM")
            or (
                cell["pass"] in {"data-flow-mutation", "opaque-predicates"}
                and cell["format"] == "PE"
                and cell["architecture"] == "AArch64"
            )
            or (
                cell["pass"] == _CODE_VIRTUALIZATION_ID and cell["format"] == "PE" and cell["architecture"] == "AArch64"
            )
            or (
                cell["pass"] == _CODE_VIRTUALIZATION_ID and cell["format"] == "Mach-O" and cell["architecture"] == "ARM"
            )
            or (cell["pass"] == _PATTERN_SUBSTITUTION_ID and cell["format"] == "ELF" and cell["architecture"] == "ARM")
        ):
            expected.add((*target, cell["pass"]))
    missing = expected - mapped

    expect(not missing and not unrequired, f"unmapped={sorted(missing)}, cases_not_required={unrequired}")


def test_platform_aggregate_checks_out_repository_before_summary() -> None:
    workflow = Path(".github/workflows/differential-corpus.yml").read_text(encoding="utf-8")
    aggregate = workflow.split("  aggregate-platform-differential:", maxsplit=1)[1]
    checkout_index = aggregate.index("uses: actions/checkout@v5")
    setup_index = aggregate.index("uses: actions/setup-python@v6")
    dependency_index = aggregate.index('python -m pip install "defusedxml>=0.7.1"')
    script_index = aggregate.index("python scripts/platform_evidence.py")

    expect(
        checkout_index < script_index
        and "cross-platform-differential-macos-x86-64" in aggregate
        and "path: platform-evidence/macos-x86-64" in aggregate
    )
    expect(setup_index < dependency_index < script_index)


def test_platform_aggregate_fails_when_summary_is_incomplete() -> None:
    workflow = Path(".github/workflows/differential-corpus.yml").read_text(encoding="utf-8")
    aggregate = workflow.split("  aggregate-platform-differential:", maxsplit=1)[1]

    expect('report["summary"]["status"] != "complete"' in aggregate)


def test_evidence_aggregators_stop_when_campaign_is_cancelled() -> None:
    differential = Path(".github/workflows/differential-corpus.yml").read_text(encoding="utf-8")
    adversarial = Path(".github/workflows/adversarial-benchmark.yml").read_text(encoding="utf-8")

    expect(
        "if: ${{ always() && !cancelled() }}" in differential
        and "if: ${{ always() && !cancelled() && (github.event_name" in adversarial
    )
