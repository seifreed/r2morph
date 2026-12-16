"""Require an exact, failure-free JUnit test case set."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from defusedxml import ElementTree

_X86_64_ZERO_REGISTERS = ("rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))

_PROFILES = {
    "elf-arm64-instruction-expansion-lsl-add": (
        "ELF AArch64 InstructionExpansion LSL-to-ADD",
        {
            "test_elf_arm64_instruction_expansion_lsl_x2_to_add_preserves_boundary_results_and_nzcv",
            "test_elf_arm64_instruction_expansion_lsl_x2_probability_zero_is_full_image_noop",
            "test_elf_arm64_instruction_expansion_lsl_x2_partial_write_restores_full_image",
            "test_elf_arm64_instruction_expansion_lsl_x2_validation_rejection_restores_full_image",
        },
    ),
    "elf-x86-32-instruction-substitution-or-and": (
        "ELF x86-32 InstructionSubstitution OR-to-AND",
        {
            *(
                "test_elf_x86_32_or_self_to_and_self_preserves_native_values_and_flags" f"[{register}-{value}-{flags}]"
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
                for value in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
                for flags in (0x2, 0x3, 0x46, 0x892)
            ),
            *(
                f"test_elf_x86_32_or_self_to_and_self_{case}[{register}]"
                for case in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validator_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ),
        },
    ),
    "elf-x86-32-instruction-substitution-self-move": (
        "ELF x86-32 InstructionSubstitution GPR self-move",
        {
            *(
                f"test_elf_x86_32_self_move_to_xchg_preserves_native_state_and_exact_bytes[{register}-{value}-{flags}]"
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
                for value in (0, 1, 0x80000000, 0xFFFFFFFF)
                for flags in (0x2, 0x3, 0x46, 0x892)
            ),
            *(
                f"test_elf_x86_32_self_move_{operation}[{register}]"
                for operation in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validator_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ),
        },
    ),
    "elf-x86-64-instruction-substitution-self-move": (
        "ELF x86-64 InstructionSubstitution GPR self-move",
        {
            *(
                f"test_elf_x86_64_self_move_to_xchg_preserves_native_state_and_exact_bytes[{register}-{flags}]"
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
                for flags in (2, 3, 70, 2194)
            ),
            *(
                f"test_elf_x86_64_self_move_probability_zero_is_full_image_noop[{register}]"
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_self_move_partial_write_restores_full_image[{register}]"
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_self_move_validation_rejection_restores_full_image[{register}]"
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
        },
    ),
    "elf-x86-64-instruction-substitution-nop-equivalence": (
        "ELF x86-64 InstructionSubstitution NOP-group self-exchange",
        {
            *(
                f"test_elf_x86_64_nop_equivalence_66_90_to_xchg_eax_preserves_native_state_and_exact_bytes[{flags}]"
                for flags in ("carry-clear", "carry-set", "zero", "mixed")
            ),
            "test_elf_x86_64_nop_equivalence_probability_zero_is_full_image_noop",
            "test_elf_x86_64_nop_equivalence_partial_write_restores_full_image",
            "test_elf_x86_64_nop_equivalence_validation_rejection_restores_full_image",
        },
    ),
    "elf-x86-64-instruction-substitution-test-self": (
        "ELF x86-64 InstructionSubstitution TEST-to-OR self",
        {
            *(
                f"test_elf_x86_64_test_self_to_or_self_preserves_native_state_and_exact_bytes[{register}-{value:x}-{flags:x}]"
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
                for value in (0, 1, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
                for flags in (2, 3, 70, 2194)
            ),
            *(
                f"test_elf_x86_64_test_self_{operation}[{register}]"
                for operation in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
        },
    ),
    "elf-x86-64-instruction-substitution-immediate-one": (
        "ELF x86-64 InstructionSubstitution ADD/SUB immediate-one",
        {
            "test_elf_x86_64_add_rbx_one_to_inc_preserves_native_result_when_cf_is_dead[zero]",
            "test_elf_x86_64_add_rbx_one_to_inc_preserves_native_result_when_cf_is_dead[one]",
            "test_elf_x86_64_add_rbx_one_to_inc_preserves_native_result_when_cf_is_dead[signed-max]",
            "test_elf_x86_64_add_rbx_one_to_inc_preserves_native_result_when_cf_is_dead[uint64-max]",
            "test_elf_x86_64_add_rbx_one_with_live_cf_is_full_image_noop",
            "test_elf_x86_64_add_rbx_one_probability_zero_is_full_image_noop",
            "test_elf_x86_64_add_rbx_one_partial_write_restores_full_image",
            "test_elf_x86_64_add_rbx_one_validation_rejection_restores_full_image",
            *(
                f"test_elf_x86_64_add_one_to_inc_preserves_native_result_for_each_declared_register[{value}-{register}]"
                for value in ("zero", "one", "signed-max", "uint64-max")
                for register in ("rax", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_add_one_to_inc_with_live_cf_is_full_image_noop_for_each_declared_register[{register}]"
                for register in ("rax", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_add_one_to_inc_{operation}_for_each_declared_register[{register}]"
                for operation in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_sub_one_to_dec_preserves_native_result_for_each_declared_register[{value}-{register}]"
                for value in ("zero", "one", "signed-min", "uint64-max")
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_sub_one_to_dec_{operation}_for_each_declared_register[{register}]"
                for operation in (
                    "with_live_cf_is_full_image_noop",
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
        },
    ),
    "elf-x86-64-instruction-substitution-xor-sub-zero": (
        "ELF x86-64 InstructionSubstitution XOR/SUB zero",
        {
            *(
                f"test_elf_x86_64_xor_self_to_sub_self_preserves_native_output_and_flags[{value}-{register}]"
                for value in ("zero", "one", "sign-bit", "all-ones")
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_xor_self_to_sub_self_{operation}[{register}]"
                for operation in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
        },
    ),
    "elf-x86-64-instruction-substitution-mov-zero": (
        "ELF x86-64 InstructionSubstitution MOV-zero to XOR/SUB",
        {
            *(
                f"test_elf_x86_64_mov_zero_to_xor_preserves_native_result_and_exact_bytes[{value}-{register}]"
                for value in ("zero", "one", "sign-bit", "all-ones")
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_mov_zero_{operation}[{register}]"
                for operation in (
                    "with_live_flags_is_full_image_noop",
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_mov_zero_to_sub_preserves_native_result_and_exact_bytes[{value}-{register}]"
                for value in ("zero", "one", "sign-bit", "all-ones")
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
            *(
                f"test_elf_x86_64_mov_zero_sub_{operation}[{register}]"
                for operation in (
                    "with_live_flags_is_full_image_noop",
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
            ),
        },
    ),
    "elf-x86-64-pattern-substitution-native": (
        "ELF x86-64 PatternSubstitution",
        {
            "test_pattern_substitution_preserves_flag_live_fixture_exit",
            "test_pattern_substitution_preserves_native_elf_x86_64_result",
            "test_pattern_substitution_and_to_sub_preserves_native_result_and_status_flags",
            "test_pattern_substitution_and_to_sub_partial_write_restores_native_image",
            "test_pattern_substitution_and_to_sub_validation_rejection_restores_native_image",
            "test_pattern_substitution_add_to_lea_preserves_native_output",
            "test_pattern_substitution_add_to_lea_partial_write_restores_native_image",
            "test_pattern_substitution_add_to_lea_validation_rejection_restores_native_image",
            "test_pattern_substitution_add_one_to_inc_preserves_native_result_when_flags_are_dead",
            "test_pattern_substitution_negative_small_immediate_uses_opposite_chain[add_negative_one_to_dec]",
            "test_pattern_substitution_negative_small_immediate_uses_opposite_chain[sub_negative_one_to_inc]",
            "test_pattern_substitution_add_to_inc_with_live_flags_is_full_image_noop",
            "test_pattern_substitution_add_to_inc_partial_write_restores_native_image",
            "test_pattern_substitution_add_to_inc_validation_rejection_restores_native_image",
            "test_pattern_substitution_additional_native_rule_families_preserve_exit[mov_reg_value]",
            "test_pattern_substitution_additional_native_rule_families_preserve_exit[set_reg_to_0]",
            "test_pattern_substitution_additional_native_rule_families_preserve_exit[sub_small]",
            "test_pattern_substitution_sub_small_with_live_carry_is_full_image_noop",
            "test_pattern_substitution_sub_small_partial_write_restores_native_image",
            "test_pattern_substitution_sub_small_validation_rejection_restores_native_image",
            "test_pattern_substitution_shl_to_imul_preserves_native_result",
            "test_pattern_substitution_shl_with_live_flags_is_full_image_noop",
            "test_pattern_substitution_unfittable_inc_dec_are_native_noops[dec_reg]",
            "test_pattern_substitution_unfittable_inc_dec_are_native_noops[inc_reg]",
            "test_pattern_substitution_inc_dec_uses_unreferenced_nop_padding[inc_reg]",
            "test_pattern_substitution_inc_dec_uses_unreferenced_nop_padding[dec_reg]",
            "test_pattern_substitution_inc_to_add_restores_extended_span_after_partial_write",
            "test_pattern_substitution_inc_to_add_restores_extended_span_after_validation_rejection",
            "test_pattern_substitution_junk_enhanced_xor_self_with_nop_is_native_noop",
            *(
                f"{name}[{profile}]"
                for name in (
                    "test_pattern_substitution_junk_enhanced_zero_move_to_xor_preserves_native_output",
                    "test_pattern_substitution_junk_enhanced_zero_move_probability_zero_is_full_image_noop",
                    "test_pattern_substitution_junk_enhanced_zero_move_partial_write_restores_native_image",
                    "test_pattern_substitution_junk_enhanced_zero_move_validation_rejection_restores_native_image",
                )
                for profile in ("xor_then_nop", "nop_then_xor")
            ),
            "test_pattern_substitution_shl_partial_write_restores_native_image",
            "test_pattern_substitution_shl_validation_rejection_restores_native_image",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[0-0]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[0-1]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[0-4294967295]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[0-4294967296]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[0-18446744073709551615]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[1-0]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[1-1]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[1-4294967295]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[1-4294967296]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[1-18446744073709551615]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[68-0]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[68-1]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[68-4294967295]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[68-4294967296]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[68-18446744073709551615]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[2261-0]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[2261-1]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[2261-4294967295]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[2261-4294967296]",
            "test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags[2261-18446744073709551615]",
            "test_elf_x86_64_mov_to_lea_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_to_lea_partial_write_rolls_back_full_image",
            "test_elf_x86_64_mov_to_lea_validator_rejection_rolls_back_full_image",
            "test_elf_x86_64_mov_ebx_edx_profile_requires_exact_encoding_and_no_relocation",
            *(
                "test_elf_x86_64_mov_ebx_edx_to_lea_preserves_values_and_status_flags" f"[{flags}-{value}]"
                for flags in (514, 515, 582, 2706)
                for value in (0, 1, 4294967295, 4294967296, 18446744073709551615)
            ),
            "test_elf_x86_64_mov_ebx_edx_to_lea_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_ebx_edx_to_lea_partial_write_rolls_back_full_image",
            "test_elf_x86_64_mov_ebx_edx_to_lea_validator_rejection_rolls_back_full_image",
            "test_elf_x86_64_add_rcx_imm3_to_lea_preserves_native_exit_and_exact_rule_bytes",
            "test_elf_x86_64_add_rcx_imm3_to_lea_probability_zero_is_full_image_noop",
            "test_elf_x86_64_add_rcx_imm3_to_lea_partial_write_rolls_back_full_image",
            "test_elf_x86_64_add_rcx_imm3_to_lea_validator_rejection_rolls_back_full_image",
            "test_elf_x86_64_add_rcx_signed_small_immediate_to_lea_preserves_result_and_bytes[-1-38]",
            "test_elf_x86_64_add_rcx_signed_small_immediate_to_lea_preserves_result_and_bytes[-8-31]",
            "test_elf_x86_64_add_rcx_signed_small_immediate_with_live_carry_is_full_image_noop",
            "test_elf_x86_64_add_rcx_signed_small_immediate_probability_zero_is_full_image_noop",
            "test_elf_x86_64_add_rcx_signed_small_immediate_partial_write_restores_full_image",
            "test_elf_x86_64_add_rcx_signed_small_immediate_validation_rejection_restores_full_image",
            "test_elf_x86_64_mov_zero_to_xor_preserves_native_result_and_exact_bytes",
            "test_elf_x86_64_mov_zero_to_xor_rejects_live_carry",
            "test_elf_x86_64_mov_zero_to_xor_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_zero_to_xor_partial_write_rolls_back_full_image",
            "test_elf_x86_64_mov_zero_to_xor_validator_rejection_rolls_back_full_image",
            *(
                f"test_elf_x86_64_gpr_zero_to_xor_preserves_native_result_and_exact_bytes[{register}]"
                for register in _X86_64_ZERO_REGISTERS
            ),
            *(f"test_elf_x86_64_gpr_zero_to_xor_rejects_live_carry[{register}]" for register in _X86_64_ZERO_REGISTERS),
            *(
                f"test_elf_x86_64_gpr_zero_to_xor_probability_zero_is_full_image_noop[{register}]"
                for register in _X86_64_ZERO_REGISTERS
            ),
            *(
                f"test_elf_x86_64_gpr_zero_to_xor_partial_write_restores_full_image[{register}]"
                for register in _X86_64_ZERO_REGISTERS
            ),
            *(
                f"test_elf_x86_64_gpr_zero_to_xor_validator_rejection_restores_full_image[{register}]"
                for register in _X86_64_ZERO_REGISTERS
            ),
            "test_partial_write_reporting_failure_is_restored_without_checkpoint",
            "test_partial_write_reporting_success_is_detected_and_restored",
            "test_failed_partial_write_with_unverifiable_rollback_raises",
            "test_validation_rejection_restores_bytes_without_checkpoint",
            "test_validator_exception_restores_bytes_and_removes_record",
        },
    ),
    "elf-aarch64-stack-strings": (
        "ELF AArch64 StackStrings",
        {
            "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string[xor_single]",
            "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string[add_shift]",
            "test_elf_arm64_stack_strings_rejects_unencoded_modes_without_writes[plain]",
            "test_elf_arm64_stack_strings_rejects_unencoded_modes_without_writes[xor_rolling]",
            "test_elf_arm64_stack_strings_probability_zero_is_full_image_noop",
            "test_elf_arm64_stack_strings_partial_write_restores_full_image",
            "test_elf_arm64_stack_strings_validation_rejection_restores_full_image",
            "test_elf_arm64_stack_strings_validation_exception_restores_full_image",
        },
    ),
    "elf-x86-32-stack-strings": (
        "ELF x86-32 StackStrings",
        {
            "test_elf_x86_32_stack_strings_preserves_exit_code",
            "test_elf_x86_32_stack_strings_probability_zero_is_full_image_noop",
            "test_elf_x86_32_stack_strings_rejects_multiple_references_without_writes",
            "test_elf_x86_32_stack_strings_partial_write_restores_full_image",
            "test_elf_x86_32_stack_strings_validation_rejection_restores_full_image",
            "test_elf_x86_32_stack_strings_validator_exception_restores_full_image",
        },
    ),
    "macho-arm64-short-jump-patching": (
        "Mach-O ARM64 ShortJumpPatching",
        {
            "test_macho_arm64_short_jump_patching_preserves_emulated_observables",
            "test_macho_arm64_short_jump_patching_probability_zero_is_full_image_noop",
            "test_macho_arm64_short_jump_patching_rejects_no_nop_slack_without_writes",
            "test_macho_arm64_short_jump_patching_partial_write_restores_full_image",
            "test_macho_arm64_short_jump_patching_validation_rejection_restores_full_image",
            "test_macho_arm64_short_jump_patching_validator_exception_restores_full_image",
        },
    ),
    "macho-arm32-thumb-short-jump-patching": (
        "Mach-O ARM32 Thumb ShortJumpPatching",
        {
            "test_macho_arm32_thumb_short_jump_patch_preserves_execution_and_mode",
            "test_macho_arm32_thumb_short_jump_rejects_bad_slack_and_missing_thumb_marker",
            "test_macho_arm32_thumb_short_jump_rejects_relocated_sections_without_writes",
            "test_macho_arm32_thumb_parser_rejects_commands_outside_declared_size",
            "test_macho_arm32_thumb_parser_rejects_header_architecture_mismatch[wrong-cpu-type]",
            "test_macho_arm32_thumb_parser_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
            "test_macho_arm32_thumb_only_processes_thumb_marked_function_entries",
            "test_macho_arm32_thumb_probability_zero_is_full_image_noop",
            "test_macho_arm32_thumb_rejects_bad_slack_without_writes_and_records",
            "test_macho_arm32_thumb_partial_write_restores_full_image_and_records",
            "test_macho_arm32_thumb_validator_rejection_restores_full_image_and_records",
            "test_macho_arm32_thumb_validator_exception_restores_full_image_and_records",
        },
    ),
    "pe-arm64-import-obfuscation": (
        "PE AArch64 ImportObfuscation",
        {
            "test_pe_arm64_import_obfuscation_preserves_emulated_state",
            "test_pe_arm64_import_obfuscation_rejects_unguarded_cave_without_writes",
            "test_pe_arm64_import_obfuscation_probability_zero_is_full_image_noop",
            "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[stub]",
            "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[callsite]",
            "test_pe_arm64_import_obfuscation_validation_rejection_restores_full_image",
            "test_pe_arm64_import_obfuscation_validation_exception_restores_full_image",
            "test_pe_arm64_import_obfuscation_rejects_mismatched_on_disk_machine",
            "test_pe_arm64_import_obfuscation_fails_closed_on_malformed_disassembly[object]",
            "test_pe_arm64_import_obfuscation_fails_closed_on_malformed_disassembly[invalid-entry]",
        },
    ),
    "pe-armnt-thumb-import-obfuscation": (
        "PE ARMNT Thumb ImportObfuscation",
        {
            "test_pe_armnt_thumb_import_obfuscation_preserves_emulated_call",
            "test_pe_armnt_thumb_import_obfuscation_rejects_unguarded_cave_without_writes",
            "test_pe_armnt_thumb_import_obfuscation_probability_zero_is_full_image_noop",
            "test_pe_armnt_thumb_import_obfuscation_partial_write_restores_full_image[stub]",
            "test_pe_armnt_thumb_import_obfuscation_partial_write_restores_full_image[callsite]",
            "test_pe_armnt_thumb_import_obfuscation_validation_failure_restores_full_image[reject]",
            "test_pe_armnt_thumb_import_obfuscation_validation_failure_restores_full_image[raise]",
            "test_pe_armnt_thumb_import_obfuscation_rejects_mismatched_on_disk_machine",
            "test_pe_armnt_thumb_import_obfuscation_fails_closed_on_malformed_disassembly[object]",
            "test_pe_armnt_thumb_import_obfuscation_fails_closed_on_malformed_disassembly[invalid-entry]",
        },
    ),
    "macho-i386-import-obfuscation": (
        "Mach-O i386 ImportObfuscation",
        {
            "test_synthetic_macho_i386_import_obfuscation_preserves_emulated_call_without_dyld",
            "test_macho_i386_import_obfuscation_rejects_unguarded_cave_without_writes",
            "test_macho_i386_import_obfuscation_probability_zero_is_full_image_noop",
            "test_macho_i386_import_obfuscation_rejects_object_file_without_writes",
            "test_macho_i386_import_obfuscation_rejects_cpu_header_mismatch_without_writes[wrong-cpu-type]",
            "test_macho_i386_import_obfuscation_rejects_cpu_header_mismatch_without_writes[wrong-subtype]",
            "test_macho_i386_import_obfuscation_fails_closed_when_xref_metadata_is_unavailable",
            "test_macho_i386_import_obfuscation_fails_closed_on_malformed_disassembly[object]",
            "test_macho_i386_import_obfuscation_fails_closed_on_malformed_disassembly[invalid-entry]",
            "test_macho_i386_import_obfuscation_rolls_back_partial_writes[stub]",
            "test_macho_i386_import_obfuscation_rolls_back_partial_writes[call]",
            "test_macho_i386_import_obfuscation_validation_failure_rolls_back[reject]",
            "test_macho_i386_import_obfuscation_validation_failure_rolls_back[raise]",
        },
    ),
    "macho-arm32-import-obfuscation": (
        "Mach-O ARM32 A32 ImportObfuscation",
        {
            "test_arm32_macho_executable_check_reads_header_from_file_not_r2_address_zero",
            "test_synthetic_macho_armv7_a32_import_obfuscation_preserves_call_semantics",
            "test_arm32_import_call_is_verified_when_radare2_omits_xref",
            "test_macho_arm32_import_obfuscation_rejects_unguarded_cave_without_writes",
            "test_macho_arm32_import_obfuscation_rejects_non_execute_mach_o_without_writes",
            "test_macho_arm32_import_obfuscation_rejects_cpu_header_mismatch_without_writes[wrong-cpu-type]",
            "test_macho_arm32_import_obfuscation_rejects_cpu_header_mismatch_without_writes[wrong-cpu-subtype]",
            "test_macho_arm32_import_obfuscation_probability_zero_is_full_image_noop",
            "test_macho_arm32_import_obfuscation_fails_closed_when_xref_metadata_is_unavailable",
            "test_macho_arm32_import_obfuscation_fails_closed_on_malformed_disassembly[object]",
            "test_macho_arm32_import_obfuscation_fails_closed_on_malformed_disassembly[invalid-entry]",
            "test_macho_arm32_import_obfuscation_rolls_back_partial_writes[stub]",
            "test_macho_arm32_import_obfuscation_rolls_back_partial_writes[call]",
            "test_macho_arm32_import_obfuscation_validation_failure_rolls_back[reject]",
            "test_macho_arm32_import_obfuscation_validation_failure_rolls_back[raise]",
        },
    ),
    "pe-arm64-self-modifying-code": (
        "PE AArch64 SelfModifyingCode",
        {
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
        },
    ),
    "pe-armnt-thumb-self-modifying-code": (
        "PE ARMNT Thumb SelfModifyingCode",
        {
            *(
                f"test_pe_armnt_thumb_self_modification_preserves_execution_and_page_protection[{argument}-{flags}]"
                for argument in (0, 1, 20, 0x7FFFFFFF)
                for flags in (0, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0xF0000000)
            ),
            "test_pe_armnt_thumb_rejects_machine_mismatch_without_changing_bytes",
            "test_pe_armnt_thumb_probability_zero_is_a_full_image_noop",
            "test_pe_armnt_thumb_partial_writes_restore_full_image[decryptor cave]",
            "test_pe_armnt_thumb_partial_writes_restore_full_image[encrypted body]",
            "test_pe_armnt_thumb_partial_writes_restore_full_image[entry branch]",
            "test_pe_armnt_thumb_validation_failure_restores_full_image[reject]",
            "test_pe_armnt_thumb_validation_failure_restores_full_image[raise]",
        },
    ),
    "elf-aarch64-pattern-substitution": (
        "ELF AArch64 PatternSubstitution",
        {
            "test_elf_arm64_pattern_substitution_rewrites_zero_move_and_preserves_results",
            "test_elf_arm64_pattern_substitution_probability_zero_is_full_image_noop",
            "test_elf_arm64_pattern_substitution_partial_write_restores_full_image",
            "test_elf_arm64_pattern_substitution_validation_rejection_restores_full_image",
            "test_elf_arm64_pattern_substitution_validation_exception_restores_full_image",
        },
    ),
    "elf-aarch64-control-flow-flattening": (
        "ELF AArch64 ControlFlowFlattening",
        {
            "test_arm64_cff_nop_sled_preserves_function_semantics",
            "test_elf_arm64_cff_probability_zero_is_full_image_noop",
            "test_elf_arm64_cff_partial_write_restores_full_image",
            "test_elf_arm64_cff_validation_rejection_restores_full_image",
            "test_elf_arm64_cff_validation_exception_restores_full_image",
        },
    ),
    "elf-aarch64-code-mobility": (
        "ELF AArch64 CodeMobility",
        {
            "test_elf_arm64_code_mobility_preserves_full_emulated_state",
            "test_elf_arm64_code_mobility_rejects_non_executable_elf_without_writes",
            "test_elf_arm64_code_mobility_probability_zero_is_full_image_noop",
            "test_elf_arm64_code_mobility_rolls_back_partial_trampoline_write",
            "test_elf_arm64_code_mobility_validation_rejection_restores_full_image",
            "test_elf_arm64_code_mobility_validator_exception_restores_full_image",
        },
    ),
    "macho-arm64-code-mobility": (
        "Mach-O AArch64 CodeMobility",
        {
            "test_macho_arm64_code_mobility_preserves_emulated_state",
            "test_macho_arm64_code_mobility_rejects_interior_xrefs_without_writes",
            "test_macho_arm64_code_mobility_rejects_unwind_sections_without_writes",
            "test_macho_arm64_code_mobility_probability_zero_preserves_full_object",
            "test_macho_arm64_code_mobility_partial_entry_write_restores_full_object",
            "test_macho_arm64_code_mobility_validation_failure_restores_full_object[reject]",
            "test_macho_arm64_code_mobility_validation_failure_restores_full_object[raise]",
        },
    ),
    "macho-arm32-code-mobility": (
        "Mach-O ARM32 CodeMobility",
        {
            "test_macho_arm32_code_mobility_preserves_emulated_state",
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[interior_xref]",
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[unwind]",
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[relocation]",
            "test_macho_arm32_code_mobility_probability_zero_preserves_full_object",
            "test_macho_arm32_code_mobility_partial_entry_write_restores_full_object",
            "test_macho_arm32_code_mobility_validation_failure_restores_full_object[reject]",
            "test_macho_arm32_code_mobility_validation_failure_restores_full_object[raise]",
        },
    ),
    "macho-arm32-constant-unfolding": (
        "Mach-O ARM32 ConstantUnfolding",
        {
            "test_macho_arm32_constant_unfolding_mutates_one_object_instruction",
            "test_macho_arm32_constant_unfolding_probability_zero_is_full_object_noop",
            "test_macho_arm32_constant_unfolding_partial_write_restores_full_object",
            "test_macho_arm32_constant_unfolding_validation_rejection_restores_full_object",
            "test_macho_arm32_constant_unfolding_validation_exception_restores_full_object",
            "test_macho_arm32_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-type]",
            "test_macho_arm32_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
        },
    ),
    "macho-x86-64-constant-unfolding": (
        "Mach-O x86-64 ConstantUnfolding",
        {
            "test_macho_x86_64_constant_unfolding_preserves_emulated_state",
            "test_macho_x86_64_constant_unfolding_probability_zero_is_full_object_noop",
            "test_macho_x86_64_constant_unfolding_rejects_live_flags_without_writes",
            "test_macho_x86_64_constant_unfolding_partial_write_restores_full_object",
            "test_macho_x86_64_constant_unfolding_validation_rejection_restores_full_object",
            "test_macho_x86_64_constant_unfolding_validation_exception_restores_full_object",
            "test_macho_x86_64_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-type]",
            "test_macho_x86_64_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
            "test_macho_x86_64_constant_unfolding_accepts_x86_64h_cpu_subtype",
        },
    ),
    "macho-arm32-function-outlining": (
        "Mach-O ARM32 FunctionOutlining",
        {
            "test_macho_arm32_function_outlining_preserves_emulated_state",
            "test_macho_arm32_function_outlining_rejects_referenced_cave_without_writes",
            "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[None]",
            "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[xref_response1]",
            "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[unavailable]",
            "test_macho_arm32_function_outlining_probability_zero_is_full_object_noop",
            "test_macho_arm32_function_outlining_partial_write_restores_full_object",
            "test_macho_arm32_function_outlining_validation_rejection_restores_full_object",
            "test_macho_arm32_function_outlining_validation_exception_restores_full_object",
        },
    ),
    "macho-arm64-function-outlining": (
        "Mach-O AArch64 FunctionOutlining",
        {
            "test_macho_arm64_function_outlining_preserves_emulated_state",
            "test_macho_arm64_function_outlining_rejects_relocations_without_writes",
            "test_macho_arm64_function_outlining_rejects_unwind_sections_without_writes",
            "test_macho_arm64_function_outlining_rejects_referenced_cave_without_writes",
            "test_macho_arm64_function_outlining_probability_zero_is_full_image_noop",
            "test_macho_arm64_function_outlining_restores_partial_entry_write",
            "test_macho_arm64_function_outlining_validator_rejection_restores_full_image",
            "test_macho_arm64_function_outlining_validator_exception_restores_full_image",
        },
    ),
    "macho-i386-function-outlining": (
        "Mach-O i386 FunctionOutlining",
        {
            "test_macho_x86_function_outlining_preserves_emulated_observables",
            "test_macho_x86_function_outlining_probability_zero_is_full_image_noop",
            "test_macho_x86_function_outlining_partial_write_restores_full_image",
            "test_macho_x86_function_outlining_validation_rejection_restores_full_image",
            "test_macho_x86_function_outlining_validation_exception_restores_full_image",
        },
    ),
    "macho-i386-stack-strings": (
        "Mach-O i386 StackStrings",
        {
            "test_macho_x86_stack_strings_preserves_emulated_observables",
            "test_macho_x86_stack_strings_probability_zero_is_full_image_noop",
            "test_macho_x86_stack_strings_rejects_unsupported_reference_without_writes",
            "test_macho_x86_stack_strings_partial_write_restores_full_image",
            "test_macho_x86_stack_strings_validation_rejection_restores_full_image",
            "test_macho_x86_stack_strings_validator_exception_restores_full_image",
        },
    ),
    "macho-x86-64-stack-strings": (
        "Mach-O x86-64 StackStrings",
        {
            "test_macho_x86_64_stack_strings_preserves_native_observables",
            "test_macho_x86_64_stack_strings_probability_zero_is_full_image_noop",
            "test_macho_x86_64_stack_strings_rejects_unsupported_reference_without_writes",
            "test_macho_x86_64_stack_strings_partial_write_restores_full_image",
            "test_macho_x86_64_stack_strings_validation_rejection_restores_full_image",
            "test_macho_x86_64_stack_strings_validator_exception_restores_full_image",
        },
    ),
    "macho-x86-64-code-mobility": (
        "Mach-O x86-64 CodeMobility",
        {
            "test_macho_x86_64_code_mobility_preserves_native_observables_and_signs",
            "test_macho_x86_64_code_mobility_probability_zero_is_full_image_noop",
            "test_macho_x86_64_code_mobility_validation_failure_restores_native_image[reject]",
            "test_macho_x86_64_code_mobility_validation_failure_restores_native_image[raise]",
            "test_macho_x86_64_code_mobility_partial_write_restores_native_image[cave]",
            "test_macho_x86_64_code_mobility_partial_write_restores_native_image[entry]",
        },
    ),
    "pe-x86-64-code-virtualization": (
        "PE x86-64 CodeVirtualization",
        {
            "test_fixed_base_pe_x64_straight_line_preview_preserves_semantics",
            "test_pe_preview_rejects_loader_relocation_targets_without_mutation[dynamic_base]",
            "test_pe_preview_rejects_loader_relocation_targets_without_mutation[relocation_directory]",
            "test_pe_preview_rejects_loader_relocation_targets_without_mutation[exception_directory]",
            "test_pe_preview_refuses_cave_with_incoming_xref",
            "test_probability_zero_is_a_full_pe_image_noop",
            "test_partial_pe_cave_write_restores_full_image",
            "test_pe_validation_failure_restores_full_image[reject]",
            "test_pe_validation_failure_restores_full_image[raise]",
        },
    ),
    "macho-i386-code-virtualization": (
        "Mach-O i386 CodeVirtualization",
        {
            "test_macho_i386_code_virtualization_preserves_abi_state",
            "test_macho_i386_probability_zero_is_a_full_image_noop",
            "test_macho_i386_rejects_pie_without_modification",
            "test_macho_i386_partial_write_restores_full_image",
            "test_macho_i386_validation_failure_restores_full_image[reject]",
            "test_macho_i386_validation_failure_restores_full_image[raise]",
            "test_macho_i386_rejects_mismatched_cpu_header_without_writes[wrong-cpu-type]",
            "test_macho_i386_rejects_mismatched_cpu_header_without_writes[unsupported-cpu-subtype]",
        },
    ),
    "macho-arm64-control-flow-flattening": (
        "Mach-O ARM64 ControlFlowFlattening",
        {
            "test_macho_arm64_cff_nop_sled_preserves_native_observables",
            "test_macho_arm64_cff_probability_zero_is_full_image_noop",
            "test_macho_arm64_cff_partial_write_restores_full_image",
            "test_macho_arm64_cff_validation_rejection_restores_full_image",
            "test_macho_arm64_cff_validator_exception_restores_full_image",
        },
    ),
    "macho-arm64-pattern-substitution": (
        "Mach-O ARM64 PatternSubstitution",
        {
            "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
            "test_macho_arm64_pattern_substitution_probability_zero_is_full_image_noop",
            "test_macho_arm64_pattern_substitution_partial_write_restores_full_image",
            "test_macho_arm64_pattern_substitution_validation_rejection_restores_full_image",
            "test_macho_arm64_pattern_substitution_validator_exception_restores_full_image",
        },
    ),
    "macho-arm64-opaque-predicates": (
        "Mach-O ARM64 OpaquePredicates",
        {
            "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
            "test_macho_arm64_opaque_predicate_rejects_non_nop_entry_without_writes",
            "test_macho_arm64_opaque_predicates_probability_zero_is_full_image_noop",
            "test_macho_arm64_opaque_predicates_partial_write_restores_full_image",
            "test_macho_arm64_opaque_predicates_validation_rejection_restores_full_image",
            "test_macho_arm64_opaque_predicates_validator_exception_restores_full_image",
        },
    ),
    "pe-armnt-thumb-api-hashing": (
        "PE ARMNT Thumb APIHashing",
        {
            "test_pe_armnt_thumb_api_hashing_preserves_imported_call_observables",
            "test_pe_armnt_thumb_api_hashing_rejects_unproven_cave_without_writes",
            "test_pe_armnt_thumb_api_hashing_with_no_selected_apis_is_a_zero_candidate_noop",
            "test_pe_armnt_thumb_api_hashing_rolls_back_partial_writes[stub]",
            "test_pe_armnt_thumb_api_hashing_rolls_back_partial_writes[callsite]",
            "test_pe_armnt_thumb_api_hashing_rolls_back_validator_rejection",
            "test_pe_armnt_thumb_api_hashing_rolls_back_validator_exception",
        },
    ),
    "pe-x86-api-hashing-forwarded-export": (
        "PE x86 APIHashing forwarded-export fallback",
        {
            "test_api_hashing_pe_x86_forwarded_export_uses_verified_iat_fallback",
            "test_api_hashing_pe_x86_forwarded_export_empty_api_list_is_full_image_noop",
            "test_api_hashing_pe_x86_forwarded_export_partial_write_restores_full_image",
            "test_api_hashing_pe_x86_forwarded_export_validator_rejection_restores_full_image",
        },
    ),
    "pe-x86-api-hashing-custom-direct-export": (
        "PE x86 APIHashing custom DLL direct export",
        {
            "test_api_hashing_pe_x86_resolves_custom_dll_export_by_hash_despite_poisoned_iat",
            "test_api_hashing_pe_x86_custom_dll_export_hash_algorithms[crc32]",
            "test_api_hashing_pe_x86_custom_dll_export_hash_algorithms[djb2]",
            "test_api_hashing_pe_x86_custom_dll_export_hash_algorithms[fnv1a]",
            "test_api_hashing_pe_x86_custom_dll_export_hash_algorithms[ror13]",
            "test_api_hashing_pe_x86_custom_dll_export_hash_algorithms[ror7]",
            "test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat[crc32]",
            "test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat[djb2]",
            "test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat[fnv1a]",
            "test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat[ror13]",
            "test_api_hashing_pe_x86_hash_collision_falls_back_to_verified_iat[ror7]",
            "test_api_hashing_pe_x86_custom_export_empty_api_list_is_full_image_noop",
            "test_api_hashing_pe_x86_custom_export_partial_stub_write_restores_full_image",
            "test_api_hashing_pe_x86_custom_export_validator_rejection_restores_full_image",
        },
    ),
    "elf-arm32-a32-mov-zero-eor-expansion": (
        "ELF ARM32 A32 MOV-zero to EOR InstructionExpansion",
        {
            "test_elf_arm32_a32_mov_zero_to_eor_preserves_registers_and_all_nzcv",
            "test_elf_arm32_a32_mov_zero_to_eor_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_mov_zero_to_eor_partial_write_restores_full_image",
            "test_elf_arm32_a32_mov_zero_to_eor_validator_rejection_restores_full_image",
        },
    ),
    "elf-arm32-a32-mov-zero-sub-expansion": (
        "ELF ARM32 A32 MOV-zero to SUB InstructionExpansion",
        {
            "test_elf_arm32_a32_mov_zero_to_sub_preserves_registers_and_all_nzcv",
            "test_elf_arm32_a32_mov_zero_to_sub_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_mov_zero_to_sub_partial_write_restores_full_image",
            "test_elf_arm32_a32_mov_zero_to_sub_validator_rejection_restores_full_image",
        },
    ),
    "elf-arm32-a32-add-sub-nzcv-liveness": (
        "ELF ARM32 A32 ADD/SUB NZCV liveness InstructionExpansion",
        {
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[add]",
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[sub]",
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[add]",
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[sub]",
        },
    ),
    "elf-x86-64-pattern-substitution-ebx-zero-xor": (
        "ELF x86-64 PatternSubstitution EBX-zero to XOR",
        {
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[0-514]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[0-515]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[0-582]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[0-2706]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[1-514]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[1-515]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[1-582]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[1-2706]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483647-514]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483647-515]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483647-582]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483647-2706]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483648-514]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483648-515]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483648-582]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[2147483648-2706]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[18446744073709551615-514]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[18446744073709551615-515]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[18446744073709551615-582]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes[18446744073709551615-2706]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes[0]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes[1]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes[2147483647]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes[2147483648]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes[18446744073709551615]",
            "test_elf_x86_64_mov_ebx_zero_to_xor_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_ebx_zero_to_xor_partial_write_restores_full_image",
            "test_elf_x86_64_mov_ebx_zero_to_xor_validator_rejection_restores_full_image",
        },
    ),
    "elf-x86-64-instruction-expansion": (
        "ELF x86-64 InstructionExpansion",
        {
            "test_elf_x86_64_shl_rdi_to_add_rdi_preserves_defined_flags_and_results",
            "test_elf_x86_64_shl_rdi_to_add_rdi_probability_zero_is_full_image_noop",
            "test_elf_x86_64_shl_rdi_to_add_rdi_partial_write_restores_full_image",
            "test_elf_x86_64_shl_rdi_to_add_rdi_validator_rejection_restores_full_image",
            *(
                "test_elf_x86_64_shl_gpr_to_add_preserves_defined_flags_and_results" f"[{register}]"
                for register in ("rcx", "rdx", "rbx", "rbp", "rsi", "r8", "r9", "r10", "r11", "r15")
            ),
            "test_elf_x86_64_add_eax_self_to_shl_when_flags_are_dead_preserves_results",
            *(
                "test_elf_x86_64_add_gpr_self_to_shl_preserves_native_results" f"[{register}]"
                for register in ("ecx", "edx", "ebx", "ebp", "esi", "edi")
            ),
            "test_elf_x86_64_add_eax_self_is_unchanged_when_carry_is_live",
            "test_elf_x86_64_add_eax_self_probability_zero_is_full_image_noop",
            "test_elf_x86_64_add_eax_self_partial_write_restores_full_image",
            "test_elf_x86_64_add_eax_self_validation_rejection_restores_full_image",
            "test_elf_x86_64_mov_eax_zero_to_xor_when_flags_are_dead_preserves_result",
            "test_elf_x86_64_mov_eax_zero_is_unchanged_when_carry_is_live",
            "test_elf_x86_64_mov_eax_zero_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_eax_zero_partial_write_restores_full_image",
            "test_elf_x86_64_mov_eax_zero_validation_rejection_restores_full_image",
            *(
                "test_elf_x86_64_mov_gpr_zero_to_xor_preserves_result" f"[{register}]"
                for register in (
                    "ecx",
                    "edx",
                    "ebx",
                    "ebp",
                    "esi",
                    "edi",
                    "r8d",
                    "r9d",
                    "r10d",
                    "r11d",
                    "r12d",
                    "r13d",
                    "r14d",
                    "r15d",
                )
            ),
        },
    ),
    "elf-x86-64-pattern-substitution-mov-reg-value-lea": (
        "ELF x86-64 PatternSubstitution MOV-to-LEA",
        {
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[0-514]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[0-515]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[0-582]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[0-2706]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[1-514]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[1-515]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[1-582]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[1-2706]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775807-514]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775807-515]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775807-582]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775807-2706]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775808-514]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775808-515]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775808-582]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[9223372036854775808-2706]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[18446744073709551615-514]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[18446744073709551615-515]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[18446744073709551615-582]",
            "test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes[18446744073709551615-2706]",
            "test_elf_x86_64_mov_rax_rbx_probability_zero_is_full_image_noop",
            "test_elf_x86_64_mov_rax_rbx_partial_write_restores_full_image",
            "test_elf_x86_64_mov_rax_rbx_validator_rejection_restores_full_image",
        },
    ),
    "elf-arm32-constant-unfolding": (
        "ELF ARM32 A32 ConstantUnfolding",
        {
            "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code",
            "test_elf_arm32_constant_unfolding_preserves_full_state_for_all_nzcv",
            "test_elf_arm32_constant_unfolding_probability_zero_is_full_image_noop",
            "test_elf_arm32_constant_unfolding_partial_write_restores_full_image",
            "test_elf_arm32_constant_unfolding_validation_rejection_restores_full_image",
            "test_elf_arm32_constant_unfolding_validation_exception_restores_full_image",
        },
    ),
    "elf-arm32-polymorphic-engine": (
        "ELF ARM32 A32 PolymorphicEngine",
        {
            "test_elf_arm32_polymorphic_engine_pattern_profile_preserves_a32_observables",
            "test_elf_arm32_polymorphic_engine_disabled_profile_is_a_full_file_noop",
            "test_elf_arm32_polymorphic_engine_restores_partial_write_failure",
            "test_elf_arm32_polymorphic_engine_validator_rejection_restores_full_image",
            "test_elf_arm32_polymorphic_engine_validator_exception_restores_full_image",
        },
    ),
    "elf-aarch64-polymorphic-engine": (
        "ELF AArch64 PolymorphicEngine",
        {
            "test_elf_aarch64_polymorphic_engine_pattern_profile_preserves_observables",
            "test_elf_aarch64_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_elf_aarch64_polymorphic_engine_partial_write_restores_full_file",
            "test_elf_aarch64_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "elf-x86-32-polymorphic-engine": (
        "ELF x86-32 PolymorphicEngine",
        {
            "test_elf_x86_32_polymorphic_engine_preserves_execution",
            "test_elf_x86_32_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_elf_x86_32_polymorphic_engine_partial_write_restores_full_file",
            "test_elf_x86_32_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "pe-arm64-polymorphic-engine": (
        "PE AArch64 PolymorphicEngine",
        {
            "test_pe_arm64_polymorphic_engine_pattern_profile_preserves_observables",
            "test_pe_arm64_polymorphic_engine_rejects_unsupported_zero_move_without_writes",
            "test_pe_arm64_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_pe_arm64_polymorphic_engine_partial_write_restores_full_file",
            "test_pe_arm64_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "pe-armnt-thumb-polymorphic-engine": (
        "PE ARMNT Thumb PolymorphicEngine",
        {
            "test_pe_armnt_thumb_polymorphic_engine_pattern_profile_preserves_observables",
            "test_pe_armnt_thumb_polymorphic_engine_rejects_flag_setting_move_without_writes",
            "test_pe_armnt_thumb_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_pe_armnt_thumb_polymorphic_engine_partial_write_restores_full_file",
            "test_pe_armnt_thumb_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "macho-arm64-polymorphic-engine": (
        "Mach-O ARM64 PolymorphicEngine",
        {
            "test_macho_arm64_polymorphic_engine_pattern_profile_preserves_observables",
            "test_macho_arm64_polymorphic_engine_rejects_unsupported_zero_move_without_writes",
            "test_macho_arm64_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_macho_arm64_polymorphic_engine_partial_write_restores_full_file",
            "test_macho_arm64_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "macho-arm32-polymorphic-engine": (
        "Mach-O ARM32 PolymorphicEngine",
        {
            "test_macho_arm32_polymorphic_engine_pattern_profile_preserves_observables",
            "test_macho_arm32_polymorphic_engine_rejects_flag_setting_move_without_writes",
            "test_macho_arm32_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_macho_arm32_polymorphic_engine_partial_write_restores_full_file",
            "test_macho_arm32_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "macho-i386-polymorphic-engine": (
        "Mach-O i386 PolymorphicEngine",
        {
            "test_macho_x86_polymorphic_engine_substitution_profile_preserves_observables",
            "test_macho_x86_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_macho_x86_polymorphic_engine_partial_write_restores_full_file",
            "test_macho_x86_polymorphic_engine_validation_rejection_restores_full_file",
        },
    ),
    "macho-x86-64-polymorphic-engine": (
        "Mach-O x86-64 PolymorphicEngine",
        {
            "test_macho_x86_64_polymorphic_engine_preserves_native_observables",
            "test_macho_x86_64_polymorphic_engine_disabled_stages_are_full_file_noop",
            "test_macho_x86_64_polymorphic_engine_partial_write_restores_full_file",
            "test_macho_x86_64_polymorphic_engine_validator_exception_restores_full_file",
        },
    ),
    "elf-arm32-api-hashing": (
        "ELF ARM32 A32 APIHashing",
        {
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
        },
    ),
    "macho-arm32-api-hashing": (
        "Mach-O ARM32 A32 APIHashing",
        {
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
        },
    ),
    "macho-i386-api-hashing": (
        "Mach-O i386 APIHashing",
        {
            "test_macho_i386_api_hashing_preserves_import_observables",
            "test_macho_i386_api_hashing_rejects_non_call_import_reference_without_writes",
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-false]",
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-true]",
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-raises]",
            "test_macho_i386_apply_is_noop_when_no_import_call_xrefs_exist",
            "test_macho_i386_apply_rolls_back_when_validation_rejects_or_raises[reject]",
            "test_macho_i386_apply_rolls_back_when_validation_rejects_or_raises[raise]",
            "test_macho_i386_apply_aborts_when_partial_write_rollback_cannot_be_verified",
        },
    ),
    "macho-self-modifying-code": (
        "Mach-O SelfModifyingCode",
        {
            "test_macho_x86_64_decrypt_stub_normalizes_radare2_address_domains",
            "test_macho_x86_64_fixed_image_self_modification_preserves_execution_and_rejects_unsafe_images",
            "test_macho_x86_64_rejects_unproven_runtime_images_without_writes[pie]",
            "test_macho_x86_64_rejects_unproven_runtime_images_without_writes[missing_mprotect]",
            "test_synthetic_macho_i386_preview_preserves_semantics_and_models_mprotect",
            "test_synthetic_macho_i386_rejects_unproven_images_without_writes[pie]",
            "test_synthetic_macho_i386_rejects_unproven_images_without_writes[missing_import]",
            "test_synthetic_macho_i386_rejects_unproven_images_without_writes[malformed_indirect_table]",
            "test_synthetic_macho_i386_rejects_unproven_images_without_writes[non_rx_text]",
            "test_macho_arm64_rva_normalization_accepts_relative_and_preferred_addresses[1260]",
            "test_macho_arm64_rva_normalization_accepts_relative_and_preferred_addresses[4294968556]",
            "test_macho_arm64_decrypt_stub_is_identical_for_rva_and_preferred_va_addresses",
            "test_macho_arm64_fixed_image_self_modification_preserves_execution_and_register_state",
            "test_macho_arm64_rejects_unproven_import_contract_without_writes[missing_mprotect]",
            "test_macho_arm64_rejects_unproven_import_contract_without_writes[missing_icache]",
            "test_macho_arm64_import_resolution_uses_loader_tables_when_radare2_omits_plt_entries",
            r"test_macho_arm64_rejects_stub_that_targets_another_import_pointer[P\x00\x00\x90\x10\x06@\xf9\x00\x02\x1f\xd6-4181721616]",
            r"test_macho_arm64_rejects_stub_that_targets_another_import_pointer[P\x00\x00\x90\x10\x02@\xf9\x00\x02\x1f\xd6-4181722640]",
            "test_macho_arm64_rejects_text_sections_outside_declared_segment_file_range",
            "test_macho_arm64_write_failure_rolls_back_target_and_cave[False-0]",
            "test_macho_arm64_write_failure_rolls_back_target_and_cave[False-4]",
            "test_macho_arm64_write_failure_rolls_back_target_and_cave[True-0]",
            "test_macho_arm64_write_failure_rolls_back_target_and_cave[True-4]",
            "test_macho_arm32_runtime_bias_resolves_both_radare2_address_domains[1056-4096]",
            "test_macho_arm32_runtime_bias_resolves_both_radare2_address_domains[5152-0]",
            "test_macho_arm32_runtime_bias_resolves_both_radare2_address_domains[9248-None]",
            "test_macho_arm32_decrypt_stub_targets_same_runtime_va_for_rva_and_preferred_va",
            "test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks",
            "test_synthetic_macho_arm32_install_failure_restores_entire_image",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[pie]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[missing_mprotect]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[bad_indirect]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[non_rx_text]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[non_writable_maxprot]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[bad_text_bounds]",
            "test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract[no_dylib]",
            "test_synthetic_macho_arm32_rejects_incoming_xrefs_to_cave",
            *{
                f"test_macho_probability_zero_is_a_full_file_noop[{fixture}]"
                for fixture in (
                    "self_modifying_code_macho_x86_64",
                    "self_modifying_code_macho_i386",
                    "self_modifying_code_macho_arm64",
                    "self_modifying_code_macho_arm32",
                )
            },
            *{
                f"test_macho_validation_rejection_restores_full_file_and_discards_record[{fixture}]"
                for fixture in (
                    "self_modifying_code_macho_x86_64",
                    "self_modifying_code_macho_i386",
                    "self_modifying_code_macho_arm64",
                    "self_modifying_code_macho_arm32",
                )
            },
            *{
                f"test_macho_validation_exception_restores_full_file_and_propagates[{fixture}]"
                for fixture in (
                    "self_modifying_code_macho_x86_64",
                    "self_modifying_code_macho_i386",
                    "self_modifying_code_macho_arm64",
                    "self_modifying_code_macho_arm32",
                )
            },
            *{
                f"test_macho_partial_write_restores_full_file[{outcome}-{write}-{fixture}]"
                for fixture in (
                    "self_modifying_code_macho_x86_64",
                    "self_modifying_code_macho_i386",
                    "self_modifying_code_macho_arm64",
                    "self_modifying_code_macho_arm32",
                )
                for write in (1, 2, 3)
                for outcome in ("partial-false", "partial-true", "partial-raises")
            },
        },
    ),
    "elf-arm32-a32-opaque-predicates": (
        "ELF ARM32 A32 OpaquePredicates",
        {
            "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state",
            "test_elf_arm32_a32_opaque_predicate_rejects_non_nop_and_rolls_back_partial_write",
            "test_elf_arm32_a32_opaque_predicate_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_opaque_predicate_validation_rejection_restores_full_image",
            "test_elf_arm32_a32_opaque_predicate_validator_exception_restores_full_image",
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[et_dyn]",
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[pt_dynamic]",
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[relocation]",
        },
    ),
    "elf-arm32-a32-substitutions-second-fixture": (
        "ELF ARM32 A32 substitutions second fixture",
        {
            "test_elf_arm32_a32_substitution_second_fixture_preserves_execution_and_state[instruction-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_preserves_execution_and_state[register-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_probability_zero_is_full_image_noop[instruction-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_probability_zero_is_full_image_noop[register-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_partial_write_restores_image[instruction-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_partial_write_restores_image[register-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_validation_rejection_restores_image[instruction-substitution]",
            "test_elf_arm32_a32_substitution_second_fixture_validation_rejection_restores_image[register-substitution]",
        },
    ),
    "elf-arm32-a32-dci-independent": (
        "independent ELF ARM32 A32 DCI",
        {
            "test_elf_arm32_a32_dci_second_fixture_preserves_full_compute_state",
            "test_elf_arm32_a32_dci_second_fixture_probability_zero_is_full_image_noop",
            "test_elf_arm32_a32_dci_second_fixture_rejects_referenced_padding_without_writes",
            "test_elf_arm32_a32_dci_second_fixture_partial_write_restores_image",
            "test_elf_arm32_a32_dci_second_fixture_validator_rejection_restores_image",
        },
    ),
    "macho-x86-64-instruction-expansion": (
        "Mach-O x86-64 InstructionExpansion object",
        {
            "test_macho_x86_64_instruction_expansion_preserves_defined_flags_and_branch",
            "test_macho_x86_64_instruction_expansion_probability_zero_is_full_image_noop",
            "test_macho_x86_64_instruction_expansion_rejects_unsafe_candidate_without_writes",
            "test_macho_x86_64_instruction_expansion_partial_write_restores_full_image",
            "test_macho_x86_64_instruction_expansion_validation_rejection_restores_full_image",
            "test_macho_x86_64_instruction_expansion_validation_exception_restores_full_image",
        },
    ),
    "macho-arm32-instruction-expansion": (
        "Mach-O ARM32 InstructionExpansion object",
        {
            "test_macho_arm32_instruction_expansion_mutates_one_object_instruction",
            "test_macho_arm32_instruction_expansion_probability_zero_is_full_image_noop",
            "test_macho_arm32_instruction_expansion_rejects_unsafe_candidate_without_writes",
            "test_macho_arm32_instruction_expansion_partial_write_restores_full_image",
            "test_macho_arm32_instruction_expansion_validation_rejection_restores_full_image",
            "test_macho_arm32_instruction_expansion_validation_exception_restores_full_image",
        },
    ),
    "macho-arm32-a32-mutations": (
        "Mach-O ARM32 A32 OpaquePredicates, ControlFlowFlattening, DataFlowMutation, "
        "AntiDisassembly, PatternSubstitution, and StackStrings",
        {
            "test_macho_arm32_a32_opaque_predicate_preserves_emulated_observables",
            "test_macho_arm32_a32_opaque_predicate_rejects_non_nop_entry_without_writes",
            "test_arm32_conditional_branch_encoder_checks_a32_alignment_and_reach",
            "test_macho_arm32_a32_opaque_predicate_probability_zero_is_full_object_noop",
            "test_macho_arm32_a32_opaque_predicate_partial_write_restores_full_object",
            "test_macho_arm32_a32_opaque_predicate_validation_rejection_restores_full_object",
            "test_macho_arm32_a32_opaque_predicate_validation_exception_restores_full_object",
            "test_macho_arm32_a32_control_flow_flattening_preserves_emulated_state",
            "test_macho_arm32_a32_control_flow_flattening_rejects_non_nop_bytes_without_writes",
            "test_macho_arm32_a32_control_flow_flattening_probability_zero_is_full_object_noop",
            "test_macho_arm32_a32_control_flow_flattening_partial_write_restores_full_object",
            "test_macho_arm32_a32_control_flow_flattening_validation_rejection_restores_full_object",
            "test_macho_arm32_a32_control_flow_flattening_validation_exception_restores_full_object",
            "test_macho_arm32_a32_data_flow_mutates_supported_leaf_and_preserves_abi",
            "test_macho_arm32_a32_gate_rejects_other_formats_and_instruction_classes",
            "test_macho_arm32_a32_data_flow_probability_zero_is_full_object_noop",
            "test_macho_arm32_a32_data_flow_partial_write_restores_full_object",
            "test_macho_arm32_a32_data_flow_validation_rejection_restores_full_object",
            "test_macho_arm32_a32_data_flow_validation_exception_restores_full_object",
            "test_macho_arm32_a32_anti_disassembly_preserves_full_state",
            "test_macho_arm32_a32_anti_disassembly_rejects_non_nop_bytes_without_writes",
            "test_macho_arm32_a32_anti_disassembly_rejects_xref_into_decoy_without_writes",
            "test_macho_arm32_a32_anti_disassembly_rejects_non_object_without_writes",
            "test_macho_arm32_a32_anti_disassembly_probability_zero_is_full_object_noop",
            "test_macho_arm32_a32_anti_disassembly_partial_write_restores_full_object",
            "test_macho_arm32_a32_anti_disassembly_validation_rejection_restores_full_object",
            "test_macho_arm32_a32_anti_disassembly_validation_exception_restores_full_object",
            "test_macho_arm32_a32_pattern_substitution_preserves_flags_and_execution",
            "test_flag_setting_a32_zero_move_is_rejected_without_writes",
            "test_macho_arm32_a32_pattern_substitution_probability_zero_is_full_object_noop",
            "test_macho_arm32_a32_pattern_substitution_partial_write_restores_full_object",
            "test_macho_arm32_a32_pattern_substitution_validation_rejection_restores_full_object",
            "test_macho_arm32_a32_pattern_substitution_validation_exception_restores_full_object",
            "test_macho_arm32_a32_recognizer_rejects_thumb_encodings",
            "test_macho_arm32_a32_stack_strings_rewrites_and_preserves_abi_observables[xor_single]",
            "test_macho_arm32_a32_stack_strings_rewrites_and_preserves_abi_observables[add_shift]",
            "test_macho_arm32_a32_unsupported_encodings_are_rejected_without_writes[plain]",
            "test_macho_arm32_a32_unsupported_encodings_are_rejected_without_writes[xor_rolling]",
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[mh_object]",
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[mh_execute]",
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[section_relocations]",
            "test_macho_arm32_a32_stack_strings_probability_zero_is_full_image_noop",
            "test_macho_arm32_a32_stack_strings_partial_write_restores_full_image",
            "test_macho_arm32_a32_stack_strings_validation_rejection_restores_full_image",
            "test_macho_arm32_a32_stack_strings_validation_exception_restores_full_image",
        },
    ),
    "macho-i386-constant-dataflow-opaque": (
        "Mach-O i386 ConstantUnfolding, DataFlowMutation, and OpaquePredicates objects",
        {
            "test_macho_x86_constant_unfolding_mutates_one_object_instruction",
            "test_macho_x86_constant_unfolding_probability_zero_is_full_image_noop",
            "test_macho_x86_constant_unfolding_rejects_live_flag_rewrite_without_writes",
            "test_macho_x86_constant_unfolding_partial_write_restores_full_image",
            "test_macho_x86_constant_unfolding_validation_rejection_restores_full_image",
            "test_macho_x86_data_flow_mutation_preserves_emulated_observables",
            "test_macho_x86_data_flow_probability_zero_preserves_full_object",
            "test_macho_x86_data_flow_rejects_unsupported_interrupt_without_writes",
            "test_macho_x86_data_flow_partial_write_restores_full_object",
            "test_macho_x86_data_flow_validation_rejection_restores_full_object",
            "test_macho_x86_opaque_predicates_preserve_emulated_observables",
            "test_macho_x86_opaque_predicates_probability_zero_is_full_object_noop",
            "test_macho_x86_opaque_predicates_rejects_missing_executable_cave_without_writes",
            "test_macho_x86_opaque_predicates_partial_write_restores_full_object",
            "test_macho_x86_opaque_predicates_validator_rejection_restores_full_object",
        },
    ),
    "pe-arm64-api-hashing-two-fixture": (
        "PE ARM64 APIHashing across two fixtures",
        {
            "test_pe_arm64_api_hashing_mutation_preserves_observable_state",
            "test_pe_arm64_api_hashing_rejects_unguarded_cave_without_writes",
            "test_pe_arm64_api_hashing_second_fixture_preserves_emulated_state",
            "test_pe_arm64_api_hashing_second_fixture_empty_api_list_is_full_image_noop",
            "test_pe_arm64_api_hashing_second_fixture_rejects_unguarded_cave_without_writes",
            "test_pe_arm64_api_hashing_second_fixture_validator_rejection_restores_full_image",
            "test_pe_arm64_api_hashing_second_fixture_partial_write_restores_full_image",
        },
    ),
}


def validate(report_path: Path, expected: set[str], label: str) -> None:
    if not report_path.is_file():
        raise ValueError(f"{label} report is missing: {report_path}")

    report = ElementTree.parse(report_path).getroot()
    cases = report.findall(".//testcase")
    names = [case.attrib.get("name", "") for case in cases]
    failures = report.findall(".//failure") + report.findall(".//error")
    skipped = report.findall(".//skipped")
    missing = sorted(expected - set(names))
    duplicates = sorted(name for name in expected if names.count(name) != 1)
    if failures or skipped or len(cases) != len(expected) or missing or duplicates:
        raise ValueError(
            f"{label} evidence is incomplete: cases={names!r}, missing={missing!r}, "
            f"duplicates={duplicates!r}, failures={len(failures)}, skipped={len(skipped)}"
        )

    print(f"Validated {len(cases)} {label} cases")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--profile", choices=sorted(_PROFILES), required=True)
    args = parser.parse_args()
    label, expected = _PROFILES[args.profile]
    try:
        validate(args.report, expected, label)
    except (OSError, ElementTree.ParseError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
