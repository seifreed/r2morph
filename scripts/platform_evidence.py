#!/usr/bin/env python3
"""Summarize cross-platform JUnit evidence without hiding incomplete targets."""

from __future__ import annotations

import argparse
import importlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

_DEFUSED_ELEMENT_TREE = cast(Any, importlib.import_module("defusedxml.ElementTree"))

_REQUIRED_CASES = {
    "macos-arm64": (
        "test_macho_handler_repair_and_codesign",
        "test_macho_arm64_string_obfuscation_preserves_native_observables",
        "test_macho_arm64_dead_code_injection_preserves_native_observables",
        "test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout",
        "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout",
        "test_nop_insertion_arm64_preserves_native_output",
        "test_instruction_substitution_arm64_preserves_native_output",
        "test_instruction_expansion_arm64_preserves_native_output",
        "test_nop_then_instruction_substitution_arm64_preserves_native_output",
        "test_register_substitution_arm64_preserves_generated_native_execution",
        "test_constant_unfolding_arm64_preserves_native_output",
        "test_x86_string_obfuscation_preserves_native_exit_code",
        "test_x86_nop_insertion_and_substitution_real",
        "test_x86_instruction_expansion_and_register_substitution_real",
        "test_x86_mutation_sequence_preserves_native_exit_code",
        "test_instruction_substitution_pe_x86_64_preserves_real_integrity",
        "test_code_virtualization_pe_x86_64_target_is_rejected_before_mutation",
        "test_generated_arm64_loader_candidate_installs_and_executes[PE]",
        "test_generated_arm64_loader_candidate_installs_and_executes[Mach-O]",
        "test_public_pass_virtualizes_generated_arm64_leaf[PE]",
        "test_public_pass_virtualizes_generated_arm64_leaf[Mach-O]",
        "test_arm64_cave_with_incoming_reference_is_rejected[PE]",
        "test_arm64_cave_with_incoming_reference_is_rejected[Mach-O]",
        "test_arm64_entry_write_failure_restores_cave_and_function[PE]",
        "test_arm64_entry_write_failure_restores_cave_and_function[Mach-O]",
        "test_pe_arm64_rejects_unwind_and_signed_images",
        "test_pe_arm64_rejects_missing_dynamic_base",
        "test_macho_arm64_rejects_non_pie_and_code_signature",
        "test_code_virtualization_macho_arm64_target_is_rejected_before_mutation",
        "test_macho_arm64_data_flow_mutation_preserves_native_observables",
        "test_macho_arm64_cff_nop_sled_preserves_native_observables",
        "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
        "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result",
        "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
        "test_macho_arm64_anti_disassembly_preserves_full_state",
        "test_macho_arm64_api_hashing_preserves_native_observables",
        "test_macho_aarch64_block_reordering_mutates_real_function_and_preserves_full_state",
        "test_macho_arm64_code_mobility_preserves_emulated_state",
        "test_macho_arm64_function_outlining_preserves_emulated_state",
        "test_macho_arm64_import_obfuscation_preserves_native_import_call",
        "test_macho_arm64_fixed_image_self_modification_preserves_execution_and_register_state",
        "test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks",
        "test_public_preview_preserves_a32_leaf_semantics_under_unicorn",
        "test_partial_function_and_referenced_cave_fail_closed",
        "test_install_write_failure_restores_entry_and_cave",
        "test_public_preview_validator_rejection_restores_entry_and_cave",
        "test_pie_loader_contract_is_rejected_without_writes",
        "test_overlapping_segment_file_mappings_are_rejected_without_writes",
        "test_macho_arm64_polymorphic_engine_pattern_profile_preserves_observables",
        "test_macho_arm64_short_jump_patching_preserves_emulated_observables",
    ),
    "macos-x86-64": (
        "test_fixed_image_macho_x64_preview_preserves_abi_observables_and_limits_writes",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_macho_i386-4102]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_macho_i386-4102]",
        "test_macho_x86_64_instruction_substitution_preserves_native_observables",
        "test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        "test_macho_x86_64_api_hashing_preserves_native_observables",
        "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables",
        "test_macho_x86_64_register_substitution_preserves_native_observables",
        "test_macho_x86_64_string_obfuscation_preserves_native_observables",
        "test_macho_x86_64_constant_unfolding_preserves_native_observables",
        "test_macho_x86_64_dead_code_injection_preserves_native_observables",
        "test_macho_x86_64_pattern_substitution_preserves_native_observables",
        "test_macho_x86_64_stack_strings_preserves_native_observables",
        "test_macho_x86_64_anti_disassembly_preserves_native_observables",
        "test_macho_x86_64_opaque_predicates_preserves_native_observables",
        "test_macho_x86_64_control_flow_flattening_preserves_native_observables",
        "test_macho_x86_64_short_jump_patching_preserves_flags",
        "test_macho_x86_64_function_outlining_preserves_native_observables",
        "test_macho_x86_64_code_mobility_preserves_native_observables",
        "test_macho_x86_64_polymorphic_engine_preserves_native_observables",
        "test_macho_x86_64_fixed_image_self_modification_preserves_execution_and_rejects_unsafe_images",
        "test_x86_mutation_sequence_preserves_native_exit_code",
        "test_x86_instruction_expansion_and_register_substitution_real",
        "test_x86_block_reordering_preserves_native_exit_code",
    ),
    "windows-pe": (
        "test_fixed_base_pe_x64_straight_line_preview_preserves_semantics",
        "test_public_pass_virtualizes_only_complete_fixed_base_armnt_function",
        "test_public_pass_rolls_back_both_sites_after_corrupt_post_install_readback",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_pe_x86.exe-4102]",
        "test_public_pass_rolls_back_both_sites_after_post_install_read_failure[corrupt-code_virtualization_pe_x86.exe-4102]",
        "test_pe_handler_checksum",
        "test_pe_handler_checksum_and_imports",
        "test_pe_handler_extended",
        "test_pe_handler_real_binary",
        "test_nop_insertion_pe_x86_64_preserves_repaired_integrity",
        "test_api_hashing_pe_x86_64_preserves_native_execution",
        "test_api_hashing_pe_x86_preserves_native_execution",
        "test_nop_insertion_pe_x86_preserves_native_execution",
        "test_tier1_pe_x86_pass_preserves_native_observables[instruction-substitution]",
        "test_tier1_pe_x86_pass_preserves_native_observables[register-substitution]",
        "test_tier1_pe_x86_pass_preserves_native_observables[instruction-expansion]",
        "test_tier1_pe_x86_pass_preserves_native_observables[constant-unfolding]",
        "test_instruction_substitution_pe_fixture_preserves_windows_exit_code",
        "test_instruction_expansion_pe_x86_64_preserves_native_execution",
        "test_register_substitution_pe_x86_64_preserves_native_execution",
        "test_constant_unfolding_pe_x86_64_preserves_native_execution",
        "test_tier1_pass_composition_pe_x86_64_preserves_native_execution",
        "test_string_obfuscation_pe_x86_64_preserves_native_execution",
        "test_string_obfuscation_pe_x86_preserves_native_execution",
        "test_stack_strings_pe_x86_64_preserves_native_result",
        "test_stack_strings_pe_x86_preserves_native_result",
        "test_anti_disassembly_pe_x86_preserves_native_result",
        "test_anti_disassembly_pe_x86_64_preserves_native_result",
        "test_short_jump_patching_pe_x86_64_preserves_flags",
        "test_short_jump_patching_pe_x86_preserves_flags",
        "test_dead_code_injection_pe_preserves_native_execution[x86-64]",
        "test_dead_code_injection_pe_preserves_native_execution[x86]",
        "test_pattern_substitution_pe_x86_64_preserves_native_observables",
        "test_pattern_substitution_pe_x86_preserves_native_observables",
        "test_data_flow_mutation_pe_x86_64_preserves_native_observables",
        "test_code_mobility_pe_x86_64_preserves_native_observables",
        "test_code_mobility_pe_x86_preserves_native_observables",
        "test_function_outlining_pe_x86_preserves_native_observables",
        "test_function_outlining_pe_x86_64_preserves_native_observables",
        "test_opaque_predicates_pe_x86_preserves_native_observables",
        "test_opaque_predicates_pe_x86_64_preserves_native_observables",
        "test_control_flow_flattening_pe_x86_preserves_native_observables",
        "test_control_flow_flattening_pe_x86_64_preserves_native_observables",
        "test_polymorphic_engine_pe_x86_64_preserves_native_execution",
        "test_polymorphic_engine_pe_x86_preserves_native_execution",
        "test_import_obfuscation_pe_x86_64_preserves_native_output",
        "test_import_obfuscation_pe_x86_preserves_native_output",
        "test_pe_x86_self_modifying_code_preserves_native_result",
        "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
        "test_data_flow_mutation_pe_x86_preserves_native_observables",
        "test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
        "test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics",
        "test_pe_x86_64_block_reordering_preserves_native_observables",
        "test_pe_x86_block_reordering_preserves_native_observables",
        "test_multiple_mutation_passes_on_x86_binary",
    ),
    "elf-arm64": (
        "test_elf_arm64_nop_insertion_preserves_native_exit_code",
        "test_elf_arm64_instruction_substitution_preserves_native_exit_code",
        "test_elf_arm64_register_substitution_preserves_native_exit_code",
        "test_elf_arm64_complex_pass_sequence_preserves_native_exit_code",
        "test_elf_arm64_constant_unfolding_zero_preserves_native_exit_code",
        "test_elf_arm64_instruction_expansion_preserves_native_exit_code",
        "test_elf_arm64_string_obfuscation_preserves_emulated_exit_code",
        "test_elf_arm64_dead_code_injection_preserves_native_exit_code",
        "test_elf_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "test_elf_arm64_pattern_substitution_rewrites_zero_move_and_preserves_results",
        "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string",
        "test_elf_arm64_anti_disassembly_preserves_full_state",
        "test_elf_arm64_anti_disassembly_restores_partial_write",
        "test_elf_arm64_anti_disassembly_restores_validator_rejection_without_checkpoint",
        "test_elf_arm64_anti_disassembly_restores_validator_exception_without_checkpoint",
        "test_elf_aarch64_block_reordering_preserves_full_emulated_state",
        "test_elf_aarch64_short_jump_patching_preserves_full_emulated_state",
        "test_elf_arm64_code_mobility_preserves_full_emulated_state",
        "test_elf_aarch64_function_outlining_preserves_full_emulated_state",
        "test_elf_aarch64_api_hashing_preserves_plt_observables_and_hash_marker",
        "test_elf_aarch64_partial_write_failure_restores_original_bytes",
        "test_elf_aarch64_unsafe_metadata_is_rejected_without_writes",
        "test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes",
        "test_elf_arm64_opaque_predicate_rejects_non_nop_sequences_without_writes",
        "test_elf_arm64_opaque_predicate_rejects_interior_xrefs_without_writes",
        "test_elf_arm64_opaque_predicate_restores_partial_write",
        "test_elf_aarch64_import_obfuscation_preserves_plt_behavior",
        "test_elf_aarch64_import_obfuscation_rejects_pie_without_changes",
        "test_elf_aarch64_import_obfuscation_rejects_symbol_owned_cave",
        "test_elf_aarch64_import_obfuscation_rejects_entrypoint_cave",
        "test_elf_aarch64_import_obfuscation_rejects_unsupported_relocation_without_changes",
        "test_elf_aarch64_import_obfuscation_rejection_leaves_calls_and_caves_unchanged",
        "test_elf_aarch64_import_obfuscation_rolls_back_partial_write_failure",
        "test_arm64_cff_nop_sled_preserves_function_semantics",
    ),
    "elf-x86-32": (
        "test_elf_x86_32_instruction_substitution_preserves_native_exit_code",
        "test_elf_x86_32_nop_insertion_preserves_native_exit_code",
        "test_elf_x86_32_register_substitution_preserves_native_exit_code",
        "test_elf_x86_32_complex_pass_sequence_preserves_native_exit_code",
        "test_elf_x86_32_constant_unfolding_zero_preserves_native_exit_code",
        "test_elf_x86_32_instruction_expansion_preserves_native_exit_code",
        "test_elf_x86_32_string_obfuscation_preserves_native_exit_code",
        "test_elf_x86_32_block_reordering_preserves_emulated_exit_code",
        "test_elf_x86_32_dead_code_injection_preserves_native_exit_code",
        "test_elf_x86_32_pattern_substitution_preserves_execution",
        "test_elf_x86_32_data_flow_mutation_preserves_emulated_exit_code",
        "test_elf_x86_32_anti_disassembly_preserves_exit_code",
        "test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code",
        "test_elf_x86_32_stack_strings_preserves_exit_code",
        "test_elf_x86_32_opaque_predicates_preserve_exit_code",
        "test_elf_x86_32_api_hashing_trampoline_preserves_native_exit_code",
        "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables",
        "test_elf_x86_32_code_mobility_preserves_execution",
        "test_elf_x86_32_function_outlining_preserves_execution",
        "test_elf_x86_32_polymorphic_engine_preserves_execution",
        "test_elf_x86_32_import_obfuscation_preserves_native_exit_code",
        "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables",
        "test_elf_x86_32_self_modifying_code_preserves_native_exit_code",
        "test_elf_x86_32_control_flow_flattening_preserves_exit_code",
        "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_elf_x86_32",
        "test_public_pass_rejects_elf_text_alias_without_writes",
        "test_public_pass_rejects_elf_page_rounded_text_alias_without_writes",
        "test_public_pass_rejects_malformed_elf_load_alignment_without_writes",
    ),
    "elf-arm-32": (
        "test_elf_arm32_instruction_substitution_preserves_emulated_exit_code",
        "test_elf_arm32_nop_insertion_preserves_emulated_exit_code",
        "test_elf_arm32_register_substitution_preserves_emulated_exit_code",
        "test_elf_arm32_complex_pass_sequence_preserves_emulated_exit_code",
        "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code",
        "test_elf_arm32_instruction_expansion_preserves_emulated_exit_code",
        "test_elf_arm32_string_obfuscation_preserves_emulated_exit_code",
        "test_elf_arm32_dead_code_injection_preserves_emulated_exit_code",
        "test_elf_arm32_a32_pattern_substitution_preserves_flags_and_execution",
        "test_elf_arm32_a32_stack_strings_rewrites_literal_call_and_preserves_state",
        "test_elf_arm32_a32_callee_that_reads_or_saves_lr_is_rejected_without_writes",
        "test_elf_arm32_a32_anti_disassembly_preserves_full_state",
        "test_elf_arm32_a32_anti_disassembly_rejects_non_nops_without_writes",
        "test_elf_arm32_a32_anti_disassembly_rejects_malformed_load_mapping_without_writes",
        "test_elf_arm32_a32_anti_disassembly_restores_partial_write",
        "test_elf_arm32_a32_anti_disassembly_restores_validator_rejection",
        "test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi",
        "test_elf_arm32_a32_gate_rejects_other_targets_and_instruction_classes",
        "test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state",
        "test_elf_arm32_a32_control_flow_flattening_rejects_relocatable_object",
        "test_elf_arm32_a32_reordering_preserves_full_emulated_state",
        "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state",
        "test_elf_arm32_a32_short_jump_patch_preserves_condition_and_state",
        "test_elf_arm32_unsafe_image_contract_is_rejected_without_writes",
        "test_elf_arm32_non_nop_slack_is_rejected_without_writes",
        "test_elf_arm32_partial_write_is_restored",
        "test_elf_arm32_a32_vm_preview_preserves_leaf_semantics_under_unicorn",
        "test_elf_arm32_a32_partial_entry_write_restores_entry_and_vm_cave",
        "test_elf_arm32_a32_rejects_unsafe_images_without_writes",
        "test_elf_arm32_a32_hash_dispatch_preserves_import_calls_and_arguments",
        "test_elf_arm32_a32_code_mobility_preserves_machine_state",
        "test_elf_arm32_function_outlining_preserves_full_modeled_state",
    ),
}
_PASS_CASES = {
    "macos-arm64": {
        "CodeVirtualization (PE AArch64)": "test_public_pass_virtualizes_generated_arm64_leaf[PE]",
        "CodeVirtualization (Mach-O AArch64)": "test_public_pass_virtualizes_generated_arm64_leaf[Mach-O]",
        "CodeVirtualization (Mach-O ARM32/A32)": "test_public_preview_preserves_a32_leaf_semantics_under_unicorn",
        "NopInsertion": "test_nop_insertion_arm64_preserves_native_output",
        "NopInsertion (x86)": "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout",
        "InstructionSubstitution": "test_instruction_substitution_arm64_preserves_native_output",
        "InstructionExpansion": "test_instruction_expansion_arm64_preserves_native_output",
        "Composition": "test_nop_then_instruction_substitution_arm64_preserves_native_output",
        "RegisterSubstitution": "test_register_substitution_arm64_preserves_generated_native_execution",
        "ConstantUnfolding": "test_constant_unfolding_arm64_preserves_native_output",
        "StringObfuscation": "test_macho_arm64_string_obfuscation_preserves_native_observables",
        "DeadCodeInjection": "test_macho_arm64_dead_code_injection_preserves_native_observables",
        "DataFlowMutation": "test_macho_arm64_data_flow_mutation_preserves_native_observables",
        "ControlFlowFlattening": "test_macho_arm64_cff_nop_sled_preserves_native_observables",
        "PatternSubstitution (AArch64)": (
            "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state"
        ),
        "StackStrings (AArch64)": "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result",
        "OpaquePredicates (AArch64)": "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
        "AntiDisassembly (AArch64)": "test_macho_arm64_anti_disassembly_preserves_full_state",
        "APIHashing (AArch64)": "test_macho_arm64_api_hashing_preserves_native_observables",
        "BlockReordering (AArch64)": (
            "test_macho_aarch64_block_reordering_mutates_real_function_and_preserves_full_state"
        ),
        "CodeMobility (AArch64)": "test_macho_arm64_code_mobility_preserves_emulated_state",
        "FunctionOutlining (AArch64)": "test_macho_arm64_function_outlining_preserves_emulated_state",
        "ImportObfuscation (AArch64)": "test_macho_arm64_import_obfuscation_preserves_native_import_call",
        "PolymorphicEngine (AArch64)": "test_macho_arm64_polymorphic_engine_pattern_profile_preserves_observables",
        "ShortJumpPatching (AArch64)": "test_macho_arm64_short_jump_patching_preserves_emulated_observables",
        "SelfModifyingCode": "test_macho_arm64_fixed_image_self_modification_preserves_execution_and_register_state",
        "SelfModifyingCode (ARM)": "test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks",
    },
    "macos-x86-64": {
        "CodeVirtualization": "test_fixed_image_macho_x64_preview_preserves_abi_observables_and_limits_writes",
        "CodeVirtualization (x86)": (
            "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_macho_i386-4102]"
        ),
        "InstructionSubstitution": "test_macho_x86_64_instruction_substitution_preserves_native_observables",
        "DataFlowMutation": "test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        "APIHashing": "test_macho_x86_64_api_hashing_preserves_native_observables",
        "ImportObfuscation": "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables",
        "RegisterSubstitution": "test_macho_x86_64_register_substitution_preserves_native_observables",
        "StringObfuscation": "test_macho_x86_64_string_obfuscation_preserves_native_observables",
        "ConstantUnfolding": "test_macho_x86_64_constant_unfolding_preserves_native_observables",
        "DeadCodeInjection": "test_macho_x86_64_dead_code_injection_preserves_native_observables",
        "PatternSubstitution": "test_macho_x86_64_pattern_substitution_preserves_native_observables",
        "StackStrings": "test_macho_x86_64_stack_strings_preserves_native_observables",
        "AntiDisassembly": "test_macho_x86_64_anti_disassembly_preserves_native_observables",
        "OpaquePredicates": "test_macho_x86_64_opaque_predicates_preserves_native_observables",
        "ControlFlowFlattening": "test_macho_x86_64_control_flow_flattening_preserves_native_observables",
        "ShortJumpPatching": "test_macho_x86_64_short_jump_patching_preserves_flags",
        "FunctionOutlining": "test_macho_x86_64_function_outlining_preserves_native_observables",
        "CodeMobility": "test_macho_x86_64_code_mobility_preserves_native_observables",
        "PolymorphicEngine": "test_macho_x86_64_polymorphic_engine_preserves_native_observables",
        "NopInsertion": "test_x86_mutation_sequence_preserves_native_exit_code",
        "InstructionExpansion": "test_x86_instruction_expansion_and_register_substitution_real",
        "BlockReordering": "test_x86_block_reordering_preserves_native_exit_code",
        "SelfModifyingCode": (
            "test_macho_x86_64_fixed_image_self_modification_preserves_execution_and_rejects_unsafe_images"
        ),
    },
    "windows-pe": {
        "CodeVirtualization": "test_fixed_base_pe_x64_straight_line_preview_preserves_semantics",
        "CodeVirtualization (ARM)": "test_public_pass_virtualizes_only_complete_fixed_base_armnt_function",
        "CodeVirtualization (x86)": (
            "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_pe_x86.exe-4102]"
        ),
        "NopInsertion": "test_nop_insertion_pe_x86_64_preserves_repaired_integrity",
        "APIHashing": "test_api_hashing_pe_x86_64_preserves_native_execution",
        "APIHashing (x86)": "test_api_hashing_pe_x86_preserves_native_execution",
        "NopInsertion (x86)": "test_nop_insertion_pe_x86_preserves_native_execution",
        "InstructionSubstitution (x86)": (
            "test_tier1_pe_x86_pass_preserves_native_observables[instruction-substitution]"
        ),
        "RegisterSubstitution (x86)": "test_tier1_pe_x86_pass_preserves_native_observables[register-substitution]",
        "InstructionExpansion (x86)": "test_tier1_pe_x86_pass_preserves_native_observables[instruction-expansion]",
        "ConstantUnfolding (x86)": "test_tier1_pe_x86_pass_preserves_native_observables[constant-unfolding]",
        "InstructionSubstitution": "test_instruction_substitution_pe_fixture_preserves_windows_exit_code",
        "InstructionExpansion": "test_instruction_expansion_pe_x86_64_preserves_native_execution",
        "RegisterSubstitution": "test_register_substitution_pe_x86_64_preserves_native_execution",
        "ConstantUnfolding": "test_constant_unfolding_pe_x86_64_preserves_native_execution",
        "Composition": "test_tier1_pass_composition_pe_x86_64_preserves_native_execution",
        "StringObfuscation": "test_string_obfuscation_pe_x86_64_preserves_native_execution",
        "StringObfuscation (x86)": "test_string_obfuscation_pe_x86_preserves_native_execution",
        "StackStrings": "test_stack_strings_pe_x86_64_preserves_native_result",
        "StackStrings (x86)": "test_stack_strings_pe_x86_preserves_native_result",
        "AntiDisassembly (x86)": "test_anti_disassembly_pe_x86_preserves_native_result",
        "AntiDisassembly": "test_anti_disassembly_pe_x86_64_preserves_native_result",
        "DeadCodeInjection": "test_dead_code_injection_pe_preserves_native_execution[x86-64]",
        "DeadCodeInjection (x86)": "test_dead_code_injection_pe_preserves_native_execution[x86]",
        "PatternSubstitution": "test_pattern_substitution_pe_x86_64_preserves_native_observables",
        "PatternSubstitution (x86)": "test_pattern_substitution_pe_x86_preserves_native_observables",
        "DataFlowMutation": "test_data_flow_mutation_pe_x86_64_preserves_native_observables",
        "CodeMobility": "test_code_mobility_pe_x86_64_preserves_native_observables",
        "CodeMobility (x86)": "test_code_mobility_pe_x86_preserves_native_observables",
        "FunctionOutlining (x86)": "test_function_outlining_pe_x86_preserves_native_observables",
        "FunctionOutlining": "test_function_outlining_pe_x86_64_preserves_native_observables",
        "DataFlowMutation (x86)": "test_data_flow_mutation_pe_x86_preserves_native_observables",
        "DataFlowMutation (AArch64)": "test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "OpaquePredicates (AArch64)": "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
        "ShortJumpPatching (AArch64)": "test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics",
        "OpaquePredicates (x86)": "test_opaque_predicates_pe_x86_preserves_native_observables",
        "OpaquePredicates": "test_opaque_predicates_pe_x86_64_preserves_native_observables",
        "ControlFlowFlattening (x86)": "test_control_flow_flattening_pe_x86_preserves_native_observables",
        "ControlFlowFlattening": "test_control_flow_flattening_pe_x86_64_preserves_native_observables",
        "PolymorphicEngine": "test_polymorphic_engine_pe_x86_64_preserves_native_execution",
        "PolymorphicEngine (x86)": "test_polymorphic_engine_pe_x86_preserves_native_execution",
        "ImportObfuscation": "test_import_obfuscation_pe_x86_64_preserves_native_output",
        "ImportObfuscation (x86)": "test_import_obfuscation_pe_x86_preserves_native_output",
        "SelfModifyingCode (x86)": "test_pe_x86_self_modifying_code_preserves_native_result",
        "SelfModifyingCode": "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
        "BlockReordering": "test_pe_x86_64_block_reordering_preserves_native_observables",
        "BlockReordering (x86)": "test_pe_x86_block_reordering_preserves_native_observables",
        "ShortJumpPatching": "test_short_jump_patching_pe_x86_64_preserves_flags",
        "ShortJumpPatching (x86)": "test_short_jump_patching_pe_x86_preserves_flags",
    },
    "elf-arm64": {
        "NopInsertion": "test_elf_arm64_nop_insertion_preserves_native_exit_code",
        "InstructionSubstitution": "test_elf_arm64_instruction_substitution_preserves_native_exit_code",
        "RegisterSubstitution": "test_elf_arm64_register_substitution_preserves_native_exit_code",
        "ConstantUnfolding": "test_elf_arm64_constant_unfolding_zero_preserves_native_exit_code",
        "InstructionExpansion": "test_elf_arm64_instruction_expansion_preserves_native_exit_code",
        "StringObfuscation": "test_elf_arm64_string_obfuscation_preserves_emulated_exit_code",
        "DeadCodeInjection": "test_elf_arm64_dead_code_injection_preserves_native_exit_code",
        "Composition": "test_elf_arm64_complex_pass_sequence_preserves_native_exit_code",
        "ControlFlowFlattening": "test_arm64_cff_nop_sled_preserves_function_semantics",
        "DataFlowMutation": "test_elf_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
        "PatternSubstitution": "test_elf_arm64_pattern_substitution_rewrites_zero_move_and_preserves_results",
        "StackStrings": "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string",
        "AntiDisassembly (AArch64)": "test_elf_arm64_anti_disassembly_preserves_full_state",
        "OpaquePredicates (AArch64)": "test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes",
        "BlockReordering": "test_elf_aarch64_block_reordering_preserves_full_emulated_state",
        "ShortJumpPatching": "test_elf_aarch64_short_jump_patching_preserves_full_emulated_state",
        "CodeMobility": "test_elf_arm64_code_mobility_preserves_full_emulated_state",
        "FunctionOutlining": "test_elf_aarch64_function_outlining_preserves_full_emulated_state",
        "APIHashing": "test_elf_aarch64_api_hashing_preserves_plt_observables_and_hash_marker",
        "ImportObfuscation": "test_elf_aarch64_import_obfuscation_preserves_plt_behavior",
    },
    "elf-x86-32": {
        "NopInsertion": "test_elf_x86_32_nop_insertion_preserves_native_exit_code",
        "InstructionSubstitution": "test_elf_x86_32_instruction_substitution_preserves_native_exit_code",
        "RegisterSubstitution": "test_elf_x86_32_register_substitution_preserves_native_exit_code",
        "ConstantUnfolding": "test_elf_x86_32_constant_unfolding_zero_preserves_native_exit_code",
        "InstructionExpansion": "test_elf_x86_32_instruction_expansion_preserves_native_exit_code",
        "Composition": "test_elf_x86_32_complex_pass_sequence_preserves_native_exit_code",
        "StringObfuscation": "test_elf_x86_32_string_obfuscation_preserves_native_exit_code",
        "BlockReordering": "test_elf_x86_32_block_reordering_preserves_emulated_exit_code",
        "DeadCodeInjection": "test_elf_x86_32_dead_code_injection_preserves_native_exit_code",
        "PatternSubstitution": "test_elf_x86_32_pattern_substitution_preserves_execution",
        "DataFlowMutation": "test_elf_x86_32_data_flow_mutation_preserves_emulated_exit_code",
        "AntiDisassembly": "test_elf_x86_32_anti_disassembly_preserves_exit_code",
        "CodeVirtualization": (
            "test_public_pass_proves_and_virtualizes_complete_ia32_function[code_virtualization_elf_x86_32"
        ),
        "ShortJumpPatching": "test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code",
        "StackStrings": "test_elf_x86_32_stack_strings_preserves_exit_code",
        "OpaquePredicates": "test_elf_x86_32_opaque_predicates_preserve_exit_code",
        "APIHashing": "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables",
        "CodeMobility": "test_elf_x86_32_code_mobility_preserves_execution",
        "FunctionOutlining": "test_elf_x86_32_function_outlining_preserves_execution",
        "PolymorphicEngine": "test_elf_x86_32_polymorphic_engine_preserves_execution",
        "ImportObfuscation": "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables",
        "SelfModifyingCode": "test_elf_x86_32_self_modifying_code_preserves_native_exit_code",
        "ControlFlowFlattening": "test_elf_x86_32_control_flow_flattening_preserves_exit_code",
    },
    "elf-arm-32": {
        "NopInsertion": "test_elf_arm32_nop_insertion_preserves_emulated_exit_code",
        "InstructionSubstitution": "test_elf_arm32_instruction_substitution_preserves_emulated_exit_code",
        "RegisterSubstitution": "test_elf_arm32_register_substitution_preserves_emulated_exit_code",
        "ConstantUnfolding": "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code",
        "InstructionExpansion": "test_elf_arm32_instruction_expansion_preserves_emulated_exit_code",
        "StringObfuscation": "test_elf_arm32_string_obfuscation_preserves_emulated_exit_code",
        "DeadCodeInjection": "test_elf_arm32_dead_code_injection_preserves_emulated_exit_code",
        "Composition": "test_elf_arm32_complex_pass_sequence_preserves_emulated_exit_code",
        "PatternSubstitution": "test_elf_arm32_a32_pattern_substitution_preserves_flags_and_execution",
        "StackStrings": "test_elf_arm32_a32_stack_strings_rewrites_literal_call_and_preserves_state",
        "AntiDisassembly": "test_elf_arm32_a32_anti_disassembly_preserves_full_state",
        "DataFlowMutation": "test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi",
        "ControlFlowFlattening": "test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state",
        "BlockReordering": "test_elf_arm32_a32_reordering_preserves_full_emulated_state",
        "OpaquePredicates": "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state",
        "ShortJumpPatching": "test_elf_arm32_a32_short_jump_patch_preserves_condition_and_state",
        "CodeVirtualization": "test_elf_arm32_a32_vm_preview_preserves_leaf_semantics_under_unicorn",
        "APIHashing": "test_elf_arm32_a32_hash_dispatch_preserves_import_calls_and_arguments",
        "CodeMobility": "test_elf_arm32_a32_code_mobility_preserves_machine_state",
        "FunctionOutlining": "test_elf_arm32_function_outlining_preserves_full_modeled_state",
    },
}


def _pass_evidence(names: Sequence[str], required_cases: dict[str, str]) -> dict[str, dict[str, Any]]:
    return {
        pass_name: {
            "required_case": case_name,
            "present": any(name.startswith(case_name) for name in names),
            "status": "complete" if any(name.startswith(case_name) for name in names) else "incomplete",
        }
        for pass_name, case_name in sorted(required_cases.items())
    }


def _report_summary(
    path: Path,
    required_cases: Sequence[str],
    pass_cases: dict[str, str],
) -> dict[str, Any]:
    root = _DEFUSED_ELEMENT_TREE.parse(path).getroot()
    cases = root.findall(".//testcase")
    names = [case.attrib.get("name", "") for case in cases]
    failures = len(root.findall(".//failure"))
    errors = len(root.findall(".//error"))
    skipped = len(root.findall(".//skipped"))
    missing_required_cases = [
        required for required in required_cases if not any(name.startswith(required) for name in names)
    ]
    pass_evidence = _pass_evidence(names, pass_cases)
    complete = (
        not failures
        and not errors
        and not skipped
        and not missing_required_cases
        and all(row["status"] == "complete" for row in pass_evidence.values())
        and bool(cases)
    )
    return {
        "report": path.name,
        "case_count": len(cases),
        "failure_count": failures,
        "error_count": errors,
        "skipped_count": skipped,
        "required_case": required_cases[0],
        "required_cases": list(required_cases),
        "required_case_present": not missing_required_cases,
        "missing_required_cases": missing_required_cases,
        "pass_evidence": pass_evidence,
        "status": "complete" if complete else "incomplete",
    }


def summarize_platform_reports(root: Path) -> dict[str, Any]:
    """Build a bounded summary for the declared cross-platform smoke targets."""
    platforms: dict[str, dict[str, Any]] = {}
    for platform_name, required_cases in _REQUIRED_CASES.items():
        reports = sorted((root / platform_name).glob("*.xml"))
        if len(reports) != 1:
            platforms[platform_name] = {
                "report": None,
                "case_count": 0,
                "failure_count": 0,
                "error_count": 0,
                "skipped_count": 0,
                "required_case": required_cases[0],
                "required_cases": list(required_cases),
                "required_case_present": False,
                "missing_required_cases": list(required_cases),
                "pass_evidence": {
                    pass_name: {
                        "required_case": case_name,
                        "present": False,
                        "status": "incomplete",
                    }
                    for pass_name, case_name in sorted(_PASS_CASES[platform_name].items())
                },
                "status": "incomplete",
                "missing_report_count": len(reports),
            }
            continue
        platforms[platform_name] = _report_summary(reports[0], required_cases, _PASS_CASES[platform_name])
    incomplete = sorted(name for name, report in platforms.items() if report["status"] != "complete")
    return {
        "schema_version": 1,
        "measurement": "cross-platform-differential-smoke",
        "platforms": platforms,
        "summary": {
            "platform_count": len(platforms),
            "complete_platforms": len(platforms) - len(incomplete),
            "incomplete_platforms": incomplete,
            "status": "complete" if not incomplete else "incomplete",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = summarize_platform_reports(args.root)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
