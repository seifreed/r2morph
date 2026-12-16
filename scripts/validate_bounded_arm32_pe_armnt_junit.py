import os
import sys
from collections import Counter
from pathlib import Path

from defusedxml import ElementTree


def validate_report(report_path: Path) -> None:
    if not report_path.is_file():
        raise SystemExit(f"Bounded ARM32/ARMNT JUnit report is missing: {report_path}")
    report = ElementTree.parse(report_path).getroot()
    cases = report.findall(".//testcase")
    bad_results = report.findall(".//failure") + report.findall(".//error") + report.findall(".//skipped")
    stack_string_cases = [
        case for case in cases if case.attrib.get("classname", "").endswith("test_stack_strings_elf_arm32")
    ]
    stack_string_counts = Counter(case.attrib.get("name", "").split("[", 1)[0] for case in stack_string_cases)
    required_stack_string_counts = {
        "test_elf_arm32_runtime_address_accepts_rva_and_preferred_va_forms": 2,
        "test_elf_arm32_a32_stack_strings_rewrites_literal_call_and_preserves_state": 2,
        "test_elf_arm32_a32_stack_strings_probability_zero_is_full_image_noop": 1,
        "test_elf_arm32_a32_unsupported_encodings_leave_file_unchanged": 2,
        "test_elf_arm32_a32_unsupported_loader_contract_is_rejected_without_writes": 5,
        "test_elf_arm32_a32_callee_that_reads_or_saves_lr_is_rejected_without_writes": 2,
        "test_elf_arm32_a32_install_failure_restores_all_file_bytes": 1,
        "test_elf_arm32_a32_validation_rejection_restores_full_image": 1,
        "test_elf_arm32_a32_validation_exception_restores_full_image": 1,
    }
    required = {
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
        "test_elf_arm32_a32_self_modifying_code_decrypts_with_wx_and_preserves_state",
        "test_elf_arm32_a32_self_modifying_code_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_self_modifying_code_rolls_back_partial_install",
        "test_elf_arm32_a32_self_modifying_code_rejects_non_static_images[1]",
        "test_elf_arm32_a32_self_modifying_code_rejects_non_static_images[3]",
        "test_elf_arm32_a32_self_modifying_code_requires_single_threaded_initialization",
        "test_elf_arm32_a32_self_modifying_code_rejects_non_eabi_v5_images",
        "test_elf_arm32_a32_self_modifying_code_rejects_execute_only_pages",
        "test_elf_arm32_function_outlining_preserves_full_modeled_state",
        "test_elf_arm32_function_outlining_probability_zero_is_full_image_noop",
        "test_elf_arm32_function_outlining_rejects_non_et_exec_without_writes",
        "test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes[dynamic-loader]",
        "test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes[relocation]",
        "test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes[unwind]",
        "test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes[page-alias]",
        "test_elf_arm32_function_outlining_rejects_incoming_xrefs[function-interior]",
        "test_elf_arm32_function_outlining_rejects_incoming_xrefs[code-cave]",
        "test_elf_arm32_function_outlining_rejects_unreferenced_declared_symbol_at_cave",
        "test_elf_arm32_function_outlining_restores_partial_entry_write",
        "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code",
        "test_elf_arm32_constant_unfolding_preserves_full_state_for_all_nzcv",
        "test_elf_arm32_constant_unfolding_probability_zero_is_full_image_noop",
        "test_elf_arm32_constant_unfolding_partial_write_restores_full_image",
        "test_elf_arm32_constant_unfolding_validation_rejection_restores_full_image",
        "test_elf_arm32_constant_unfolding_validation_exception_restores_full_image",
        "test_elf_arm32_function_outlining_aborts_if_rollback_fails",
        "test_elf_arm32_nop_insertion_preserves_emulated_exit_code",
        "test_elf_arm32_nop_rewrite_preserves_flags_and_callee_saved_state_and_writes_exact_instruction",
        "test_elf_arm32_nop_probability_zero_and_unsafe_mov_are_noops",
        "test_elf_arm32_nop_partial_write_is_restored_and_not_counted",
        "test_elf_arm32_a32_pattern_substitution_preserves_flags_and_execution",
        "test_flag_setting_elf_a32_zero_move_is_rejected_without_writes",
        "test_elf_arm32_pattern_substitution_probability_zero_is_full_image_noop",
        "test_elf_arm32_pattern_substitution_partial_write_restores_full_image",
        "test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image",
        "test_nop_insertion_pe_armnt_thumb_probability_zero_is_a_full_image_noop",
        "test_nop_insertion_pe_armnt_thumb_validation_rejection_restores_full_image",
        "test_nop_insertion_pe_armnt_thumb_partial_instruction_write_restores_full_image",
    }
    names = [case.attrib.get("name", "") for case in cases]
    missing = sorted(required - set(names))
    duplicates = sorted(name for name in required if names.count(name) > 1)
    if (
        bad_results
        or len(cases) != len(required) + 17
        or missing
        or duplicates
        or stack_string_counts != required_stack_string_counts
    ):
        collection_failure = "; pytest collected no cases" if not cases else ""
        print(
            "Bounded ARM32/ARMNT emulator evidence is incomplete: "
            f"cases={names!r}, missing={missing!r}, duplicates={duplicates!r}, "
            f"bad_results={len(bad_results)}, "
            f"stack_string_cases={dict(stack_string_counts)!r}{collection_failure}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    print(
        f"Validated {len(cases)} required bounded ARM32/ARMNT emulator cases including "
        "17 StackStrings cases, 4 ELF ARM32 NOP cases, "
        "8 ELF ARM32 SelfModifyingCode cases, and "
        "12 ELF ARM32 FunctionOutlining cases and 4 ELF ARM32 PatternSubstitution cases"
    )


def main() -> None:
    report_path = Path(os.environ["RUNNER_TEMP"]) / "arm32-pe-armnt-bounded-emulator.xml"
    validate_report(report_path)


if __name__ == "__main__":
    main()
