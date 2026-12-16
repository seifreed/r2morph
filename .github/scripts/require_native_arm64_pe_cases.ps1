[xml]$report = Get-Content -Raw windows-arm64-pe-nop.xml
$cases = $report.SelectNodes("//testcase")
if ($report.SelectNodes("//failure|//error|//skipped").Count -ne 0) {
  throw "Native ARM64 PE evidence contains failures, errors, or skips"
}
if ($cases.Count -ne 61) {
  throw "Expected exactly 61 native ARM64 PE cases, found $($cases.Count)"
}
foreach ($required in @(
  "test_pe_arm64_nop_insertion_preserves_native_exit_code[rdata-self-move]",
  "test_pe_arm64_nop_insertion_preserves_native_exit_code[nop-and-multiple-self-moves]",
  "test_pe_arm64_nop_insertion_zero_probability_is_a_noop[rdata-self-move]",
  "test_pe_arm64_nop_insertion_zero_probability_is_a_noop[nop-and-multiple-self-moves]",
  "test_pe_arm64_nop_insertion_leaves_unsupported_branch_unchanged",
  "test_pe_arm64_nop_insertion_restores_partial_instruction_write",
  "test_pe_arm64_nop_insertion_restores_after_failed_instruction_readback",
  "test_pe_arm64_nop_insertion_validation_rejection_rolls_back_full_image",
  "test_pe_arm64_string_obfuscation_preserves_native_exit_code",
  "test_pe_arm64_string_obfuscation_probability_zero_is_full_image_noop",
  "test_pe_arm64_string_obfuscation_partial_write_restores_full_image",
  "test_pe_arm64_string_obfuscation_validation_rejection_restores_full_image",
  "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_string_obfuscation]",
  "test_pe_arm64_register_substitution_preserves_native_exit_code[pe_arm64_dead_code]",
  "test_pe_arm64_register_substitution_mutates_code_and_preserves_image_structure",
  "test_pe_arm64_register_substitution_probability_zero_is_byte_noop",
  "test_pe_arm64_register_substitution_skips_functions_with_calls",
  "test_pe_arm64_register_substitution_validation_rejection_rolls_back_full_image",
  "test_pe_arm64_register_substitution_partial_write_restores_full_image",
  "test_pe_arm64_instruction_substitution_preserves_native_exit_code",
  "test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop",
  "test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image",
  "test_pe_arm64_instruction_substitution_partial_write_restores_full_image",
  "test_pe_arm64_constant_unfolding_preserves_native_exit_code",
  "test_pe_arm64_constant_unfolding_preserves_native_results_across_values",
  "test_pe_arm64_constant_unfolding_probability_zero_preserves_full_image",
  "test_pe_arm64_constant_unfolding_partial_write_restores_full_image",
  "test_pe_arm64_constant_unfolding_validator_rejection_restores_full_image",
  "test_pe_arm64_instruction_expansion_preserves_native_exit_code",
  "test_pe_arm64_instruction_expansion_probability_zero_is_full_image_noop",
  "test_pe_arm64_instruction_expansion_validation_rejection_restores_full_image",
  "test_pe_arm64_instruction_expansion_partial_write_restores_full_image",
  "test_pe_arm64_dead_code_injection_preserves_native_exit_code",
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
  "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
  "test_pe_arm64_opaque_predicates_probability_zero_preserves_full_image",
  "test_pe_arm64_opaque_predicates_partial_write_restores_full_image",
  "test_pe_arm64_opaque_predicates_validation_rejection_restores_full_image",
  "test_pe_arm64_anti_disassembly_preserves_full_state",
  "test_pe_arm64_anti_disassembly_probability_zero_preserves_full_image",
  "test_pe_arm64_anti_disassembly_partial_write_restores_full_image",
  "test_pe_arm64_anti_disassembly_validation_rejection_restores_full_image",
  "test_pe_arm64_opaque_predicates_preserve_native_process_result",
  "test_pe_arm64_anti_disassembly_preserves_native_process_result",
  "test_pe_arm64_short_jump_patching_preserves_native_result[zero]",
  "test_pe_arm64_short_jump_patching_preserves_native_result[one]",
  "test_pe_arm64_short_jump_patching_preserves_native_result[bit3]",
  "test_pe_arm64_short_jump_patching_preserves_native_result[bits3and4]",
  "test_pe_arm64_short_jump_patching_probability_zero_is_full_image_noop",
  "test_pe_arm64_short_jump_patching_partial_write_restores_full_image",
  "test_pe_arm64_short_jump_patching_validator_rejection_restores_full_image"
)) {
  $matches = @($cases | Where-Object { $_.GetAttribute("name") -eq $required })
  if ($matches.Count -ne 1) { throw "Expected exactly one native case: $required" }
}

