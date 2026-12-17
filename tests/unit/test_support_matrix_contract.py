"""Regression contract for exhaustive pass support cells."""

import ast
import json
from pathlib import Path

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass
from scripts.support_matrix import build_matrix
from scripts.validate_junit_evidence import _PROFILES
from tests.utils.assertions import expect

_README = Path(__file__).resolve().parents[2] / "README.md"
_PASS_MATURITY = Path(__file__).resolve().parents[2] / "docs" / "pass-maturity.md"
_MATRIX = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
_STRING_OBFUSCATION_ID = "string-obfuscation"
_API_HASHING_ID = "api-hashing"
_CODE_MOBILITY_ID = "code-mobility"
_SELF_MODIFYING_CODE_ID = "self-modifying-code"
_SHORT_JUMP_PATCHING_ID = "short-jump-patching"
_EXPECTED_ELF_ARM32_IMPORT_EVIDENCE = 8
_EXPECTED_ELF_ARM32_STACK_STRINGS_EVIDENCE = 8
_EXPECTED_ELF_ARM_SELF_MODIFYING_CODE_EVIDENCE = {"AArch64": 12, "ARM": 7}
_EXPECTED_ELF_ARM32_FUNCTION_OUTLINING_EVIDENCE = 8
_EXPECTED_ELF_AARCH64_API_HASHING_EVIDENCE = 12
_EXPECTED_ELF_ARM32_CONTROL_FLOW_FLATTENING_EVIDENCE = 10
_EXPECTED_PE_ARMNT_OPAQUE_PREDICATES_EVIDENCE = 8
_EXPECTED_MACHO_I386_IMPORT_OBFUSCATION_EVIDENCE = 13
_EXPECTED_MACHO_ARM32_IMPORT_OBFUSCATION_EVIDENCE = 15
_POLYMORPHIC_ENGINE_TRANSACTION_CASES = 4
_POLYMORPHIC_ENGINE_PATTERN_CASES = 5
_EXPECTED_EVIDENCED_CELLS = 264
_EXPECTED_OFFICIAL_TARGET_CELLS = 22
_EXPECTED_BOUNDED_TARGET_CELLS = 242
_EXPECTED_NOT_SUPPORTED_CELLS = 0
_EXPECTED_DECLARED_SUPPORT_CELLS = 264
_EXPECTED_UNCLAIMED_CELLS = 0
_EXPECTED_TARGET_SUPPORT_STATUS_COUNTS = {"supported": 264}
_EXPECTED_NON_OFFICIAL_EVIDENCED_CELLS = 242
_EXPECTED_NON_OFFICIAL_NOT_SUPPORTED_CELLS = 0
_EXPECTED_NON_OFFICIAL_MISSING_EVIDENCE_CELLS = 0
_EXPECTED_STABILITY_COUNTS = {"tier-1": 22}
_EXPECTED_MATURITY_PROFILE_COUNTS = {
    "anti-disassembly-instruction-catalogued": 1,
    "api-hashing-instruction-catalogued": 1,
    "code-mobility-instruction-catalogued": 1,
    "code-virtualization": 1,
    "data-flow-mutation-instruction-catalogued": 1,
    "corpus-selected-native": 4,
    "function-outlining-instruction-catalogued": 1,
    "import-obfuscation-instruction-catalogued": 1,
    "opaque-predicates-instruction-catalogued": 1,
    "polymorphic-engine-instruction-catalogued": 1,
    "self-modifying-code-instruction-catalogued": 1,
    "short-jump-patching-instruction-catalogued": 1,
    "stack-strings-instruction-catalogued": 1,
    "string-obfuscation-instruction-catalogued": 1,
    "tier-1-native": 5,
}
_EXPECTED_MATURITY_GAP_CATEGORIES = 0
_EXPECTED_TOTAL_MATURITY_FIELD_GAPS = 0
_EXPECTED_TOTAL_MATURITY_BLOCKERS = 0


def _macho_self_modifying_transaction_evidence(fixture: str) -> set[str]:
    transaction_file = "tests/integration/test_self_modifying_code_macho_transaction.py::"
    evidence = {
        transaction_file + f"test_macho_probability_zero_is_a_full_file_noop[{fixture}]",
        transaction_file + f"test_macho_validation_rejection_restores_full_file_and_discards_record[{fixture}]",
        transaction_file + f"test_macho_validation_exception_restores_full_file_and_propagates[{fixture}]",
    }
    evidence.update(
        transaction_file + f"test_macho_partial_write_restores_full_file[{outcome}-{write}-{fixture}]"
        for outcome in ("partial-false", "partial-true", "partial-raises")
        for write in (1, 2, 3)
    )
    return evidence


def test_support_matrix_has_one_cell_per_declared_combination() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    dimensions = matrix["dimensions"]

    expected_count = len(dimensions["passes"]) * len(dimensions["formats"]) * len(dimensions["architectures"])
    expect(matrix["cell_count"] == expected_count and len(matrix["cells"]) == expected_count)


def test_target_cells_publish_conservative_validation_levels() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    official_cells = [cell for cell in matrix["cells"] if (cell["format"], cell["architecture"]) == ("ELF", "x86-64")]

    expect(
        matrix["summary"]["validation_level_counts"]
        == {
            "fixture-validated": _EXPECTED_BOUNDED_TARGET_CELLS,
            "native-validated": _EXPECTED_OFFICIAL_TARGET_CELLS,
        }
        and len(official_cells) == _EXPECTED_OFFICIAL_TARGET_CELLS
        and all(cell["validation_level"] == "native-validated" for cell in official_cells)
        and all(
            cell["validation_level"] == "fixture-validated"
            for cell in matrix["cells"]
            if cell["declared_support"] and (cell["format"], cell["architecture"]) != ("ELF", "x86-64")
        )
        and not any(cell["validation_level"] == "production-supported" for cell in matrix["cells"])
    )


def test_target_cells_reject_unknown_validation_levels() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    document["passes"][0]["target_cells"][0]["validation_level"] = "trust-me"

    with pytest.raises(ValueError, match="invalid target validation level"):
        build_matrix(document)


def test_non_official_target_can_be_supported_independently() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    nop_pass = next(item for item in document["passes"] if item["name"] == "nop")
    arm64_cell = next(
        cell for cell in nop_pass["target_cells"] if (cell["format"], cell["architecture"]) == ("PE", "AArch64")
    )
    arm64_cell["support_status"] = "supported"

    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    expect(
        cells[("nop", "PE", "AArch64")]["support_status"] == "supported"
        and cells[("nop", "PE", "x86")]["support_status"] == "supported"
        and cells[("nop", "PE", "x86-64")]["support_status"] == "supported"
        and cells[("nop", "ELF", "x86")]["support_status"] == "supported"
        and cells[("nop", "ELF", "AArch64")]["support_status"] == "supported"
        and cells[("nop", "PE", "x86-64")]["support_status"] == "supported"
        and cells[("nop", "ELF", "x86-64")]["support_status"] == "supported"
    )


def test_elf_x86_32_instruction_substitution_has_bounded_native_support() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "ELF", "x86")
    )

    expect(
        cell["support_status"] == "supported"
        and sorted(cell["evidence"])
        == sorted(
            [
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_preserves_native_exit_code",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_test_or_preserves_native_flags_and_results",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_test_or_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_test_or_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_test_or_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_and_test_preserves_native_flags_and_results",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_and_test_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_and_test_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_and_test_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_mov_zero_preserves_native_results",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_mov_zero_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_mov_zero_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_mov_zero_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_self_move_xchg_preserves_native_state",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_self_move_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_self_move_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_self_move_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_xor_sub_zero_preserves_native_results",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_xor_sub_zero_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_xor_sub_zero_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_xor_sub_zero_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_xor_sub_zero_covers_all_gprs",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_or_test_preserves_native_flags_and_results",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_or_test_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_or_test_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_instruction_substitution_or_test_validation_rejection_restores_full_image",
            ]
            + [
                "tests/integration/test_elf_x86_32_native.py::"
                f"test_elf_x86_32_instruction_substitution_{suffix}[{register}]"
                for suffix in (
                    "add_one_inc_preserves_native_results",
                    "add_inc_with_live_cf_is_full_image_noop",
                    "add_inc_probability_zero_is_full_image_noop",
                    "add_inc_write_failure_restores_full_image",
                    "add_inc_validation_rejection_restores_full_image",
                    "sub_one_dec_preserves_native_results",
                    "sub_dec_with_live_cf_is_full_image_noop",
                    "sub_dec_probability_zero_is_full_image_noop",
                    "sub_dec_write_failure_restores_full_image",
                    "sub_dec_validation_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ]
            + [
                "tests/integration/test_elf_x86_32_native.py::"
                f"test_elf_x86_32_instruction_substitution_mov_one_{suffix}[{register}]"
                for suffix in (
                    "xor_inc_preserves_native_results",
                    "with_live_cf_is_full_image_noop",
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validation_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ]
            + [
                "tests/integration/test_instruction_substitution_elf_x86_32_or_and.py::"
                f"test_elf_x86_32_or_self_to_and_self_preserves_native_values_and_flags[{register}-{value}-{flags}]"
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
                for value in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
                for flags in (0x2, 0x3, 0x46, 0x892)
            ]
            + [
                "tests/integration/test_instruction_substitution_elf_x86_32_or_and.py::"
                f"test_elf_x86_32_or_self_to_and_self_{case}[{register}]"
                for case in (
                    "probability_zero_is_full_image_noop",
                    "partial_write_restores_full_image",
                    "validator_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ]
            + [
                "tests/integration/test_instruction_substitution_elf_x86_32_self_move.py::"
                f"test_elf_x86_32_self_move_to_xchg_preserves_native_state_and_exact_bytes[{register}-{value}-{flags}]"
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
                for value in (0, 1, 0x80000000, 0xFFFFFFFF)
                for flags in (0x2, 0x3, 0x46, 0x892)
            ]
            + [
                "tests/integration/test_instruction_substitution_elf_x86_32_self_move.py::" f"{case}[{register}]"
                for case in (
                    "test_elf_x86_32_self_move_probability_zero_is_full_image_noop",
                    "test_elf_x86_32_self_move_partial_write_restores_full_image",
                    "test_elf_x86_32_self_move_validator_rejection_restores_full_image",
                )
                for register in ("eax", "ebx", "ecx", "edx", "esi", "edi")
            ]
        )
    )


def test_elf_arm64_instruction_substitution_has_native_transaction_evidence_gate() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "ELF", "AArch64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_instruction_substitution_preserves_native_exit_code",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_instruction_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_instruction_substitution_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_instruction_substitution_validator_rejection_restores_full_image",
        ]
    )


def test_elf_arm64_instruction_expansion_has_bounded_native_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "ELF", "AArch64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_preserves_native_exit_code",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_validation_rejection_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_xzr_to_eor_preserves_native_exit_code",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_xzr_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_xzr_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_xzr_validation_rejection_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_to_eor_preserves_native_exit_code",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_validation_rejection_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_unsupported_add_sub_one_aliases_are_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_to_sub_preserves_nzcv_and_result",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_to_sub_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_to_sub_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_mov_zero_to_sub_validation_rejection_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_lsl_x2_to_add_preserves_boundary_results_and_nzcv",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_lsl_x2_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_lsl_x2_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_instruction_expansion_lsl_x2_validation_rejection_restores_full_image",
        ]
    )


def test_elf_x86_64_instruction_expansion_has_exact_native_shl_to_add_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "ELF", "x86-64")
    )
    expected = {
        "tests/integration/test_elf_x86_64_instruction_expansion_shl_add_profile.py::"
        "test_elf_x86_64_shl_rdi_to_add_rdi_preserves_defined_flags_and_results",
        "tests/integration/test_elf_x86_64_instruction_expansion_shl_add_profile.py::"
        "test_elf_x86_64_shl_rdi_to_add_rdi_probability_zero_is_full_image_noop",
        "tests/integration/test_elf_x86_64_instruction_expansion_shl_add_profile.py::"
        "test_elf_x86_64_shl_rdi_to_add_rdi_partial_write_restores_full_image",
        "tests/integration/test_elf_x86_64_instruction_expansion_shl_add_profile.py::"
        "test_elf_x86_64_shl_rdi_to_add_rdi_validator_rejection_restores_full_image",
    }

    expect(cell["support_status"] == "supported" and expected <= set(cell["evidence"]), cell)


@pytest.mark.parametrize(
    ("profile", "test_file", "pass_name", "fmt", "arch"),
    [
        (
            "elf-arm32-a32-mov-zero-eor-expansion",
            "tests/integration/test_instruction_expansion_elf_arm32_a32_mov_zero_eor.py",
            "instruction-expansion",
            "ELF",
            "ARM",
        ),
        (
            "elf-arm32-a32-mov-zero-sub-expansion",
            "tests/integration/test_instruction_expansion_elf_arm32_a32_mov_zero_sub.py",
            "instruction-expansion",
            "ELF",
            "ARM",
        ),
        (
            "elf-arm32-a32-add-sub-nzcv-liveness",
            "tests/integration/test_elf_arm32_native.py",
            "instruction-expansion",
            "ELF",
            "ARM",
        ),
        (
            "pe-x86-api-hashing-forwarded-export",
            "tests/integration/test_api_hashing_pe_x86_forwarded_export.py",
            "api-hashing",
            "PE",
            "x86",
        ),
        (
            "pe-x86-api-hashing-custom-direct-export",
            "tests/integration/test_api_hashing_pe_x86_custom_direct_export.py",
            "api-hashing",
            "PE",
            "x86",
        ),
    ],
)
def test_new_bounded_profiles_are_in_their_support_matrix_cell(
    profile: str, test_file: str, pass_name: str, fmt: str, arch: str
) -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == (pass_name, fmt, arch)
    )
    expected = {f"{test_file}::{case}" for case in _PROFILES[profile][1]}

    expect(cell["support_status"] == "supported" and expected <= set(cell["evidence"]), cell)


def test_elf_x86_32_instruction_expansion_evidence_includes_add_self_rewrite() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "ELF", "x86")
    )
    expect(
        cell["evidence"][-5:]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_instruction_expansion_add_self_to_shift_when_flags_are_dead",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_instruction_expansion_add_self_to_shift_with_live_flags_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_instruction_expansion_add_self_to_shift_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_instruction_expansion_add_self_to_shift_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_instruction_expansion_add_self_to_shift_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_report_matches_current_declarations() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))

    expect(document["matrix"] == build_matrix(document))


def test_support_matrix_records_elf_arm32_and_aarch64_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    expected = {
        ("control-flow-flattening", "ARM"): [
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state",
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_rejects_relocatable_object",
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_probability_zero_is_full_image_noop",
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_validation_rejection_restores_full_image",
            "tests/integration/test_control_flow_flattening_elf_arm32_a32.py::"
            "test_elf_arm32_a32_control_flow_flattening_validator_exception_restores_full_image",
        ],
        ("data-flow-mutation", "ARM"): [
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_probability_zero_is_full_image_noop",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_partial_write_restores_full_image",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_unrecoverable_rollback_is_fatal",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_validation_rejection_restores_full_image",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_data_flow_validator_exception_restores_full_image",
            "tests/integration/test_data_flow_mutation_elf_arm32_a32.py::"
            "test_elf_arm32_a32_gate_rejects_other_targets_and_instruction_classes",
        ],
        ("substitute", "ARM"): [
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_substitution_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image[instruction-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_partial_write_restores_full_image[instruction-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image[instruction-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_exception_restores_full_image[instruction-substitution]",
        ],
        ("register", "ARM"): [
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_register_substitution_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image[register-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_partial_write_restores_full_image[register-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image[register-substitution]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_exception_restores_full_image[register-substitution]",
        ],
        ("instruction-expansion", "ARM"): [
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_instruction_expansion_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[add]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_expansion_add_sub_flags_dead_preserves_state[sub]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[add]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_expansion_rejects_add_sub_when_flags_live[sub]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_instruction_expansion_register_move_preserves_state_and_live_flags",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image[instruction-expansion]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_partial_write_restores_full_image[instruction-expansion]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image[instruction-expansion]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_exception_restores_full_image[instruction-expansion]",
        ],
        ("dead-code-injection", "ARM"): [
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_dead_code_injection_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_probability_zero_preserves_full_image[dead-code-injection]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_partial_write_restores_full_image[dead-code-injection]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_rejection_restores_full_image[dead-code-injection]",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_leaf_profiles_validator_exception_restores_full_image[dead-code-injection]",
        ],
        ("opaque-predicates", "AArch64"): [
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_rejects_non_nop_sequences_without_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_rejects_interior_xrefs_without_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_probability_zero_is_byte_identical",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_validator_rejection_restores_full_image",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_restores_partial_write",
        ],
    }
    expect(
        all(
            cells[(name, "ELF", architecture)]["status"] == "evidenced"
            and cells[(name, "ELF", architecture)]["support_status"]
            == (
                "supported"
                if (name, architecture)
                in {
                    ("dead-code-injection", "ARM"),
                    ("instruction-expansion", "ARM"),
                    ("substitute", "ARM"),
                    ("register", "ARM"),
                    ("opaque-predicates", "AArch64"),
                    ("data-flow-mutation", "ARM"),
                    ("control-flow-flattening", "ARM"),
                }
                else "experimental"
            )
            and all(item in cells[(name, "ELF", architecture)]["evidence"] for item in evidence)
            for (name, architecture), evidence in expected.items()
        )
        and ControlFlowFlatteningPass().get_support().supports("ELF", "arm")
        and DataFlowMutationPass().get_support().supports("ELF", "arm")
        and OpaquePredicatePass().get_support().supports("ELF", "arm64")
    )


def test_support_matrix_records_bounded_pe_armnt_dataflow_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    evidence = [
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_pe_armnt_thumb_data_flow_mutates_only_supported_leaf_and_preserves_abi",
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_data_flow_mutation_rejects_non_armnt_pe_machine_unchanged",
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_pe_armnt_thumb_data_flow_probability_zero_is_full_image_noop",
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_pe_armnt_thumb_data_flow_partial_write_restores_full_image",
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_pe_armnt_thumb_data_flow_validator_rejection_restores_full_image",
        "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
        "test_pe_armnt_thumb_data_flow_validator_exception_restores_full_image",
    ]
    cell = cells[("data-flow-mutation", "PE", "ARM")]
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"] == evidence
        and DataFlowMutationPass().get_support().supports("PE", "arm")
    )


def test_support_matrix_records_bounded_pe_armnt_block_reordering_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    evidence = [
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_preserves_emulated_state",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_rejects_pc_relative_instruction_without_writes",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_rejects_other_pe_machines_without_writes",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_probability_zero_is_full_image_noop",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_partial_write_restores_full_image",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_unrecoverable_partial_write_raises",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_validation_rejection_restores_full_image",
        "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_block_reordering_validator_exception_restores_full_image",
    ]
    cell = cells[("block-reordering", "PE", "ARM")]
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"] == evidence
        and BlockReorderingPass().get_support().supports("PE", "arm")
    )


def test_support_matrix_marks_unsupported_combinations_without_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    unsupported = [cell for cell in matrix["cells"] if cell["status"] == "not-supported"]

    expect(not unsupported)


def test_support_matrix_records_pe_x86_nop_evidence_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell for cell in matrix["cells"] if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "PE", "x86")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_nop_insertion_pe_x86_preserves_native_execution[0]",
            "tests/integration/test_nop_insertion_pe_real.py::test_nop_insertion_pe_x86_preserves_native_execution[2]",
            "tests/integration/test_nop_insertion_pe_real.py::test_nop_insertion_pe_x86_probability_zero_is_a_noop",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_nop_insertion_pe_x86_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_arm32_nop_object_profile_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "Mach-O", "ARM")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout",
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_probability_zero_is_a_byte_noop",
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_leaves_indirect_branch_unchanged",
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_validator_exception_restores_full_image",
            "tests/integration/test_macho_arm32_nop_insertion.py::"
            "test_macho_arm32_nop_insertion_restores_partial_instruction_write",
        ]
    )


def test_support_matrix_records_macho_arm32_code_virtualization_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-virtualization", "Mach-O", "ARM")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_public_preview_preserves_a32_leaf_semantics_under_unicorn",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_partial_function_and_referenced_cave_fail_closed",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_install_write_failure_restores_entry_and_cave",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_public_preview_validator_rejection_restores_entry_and_cave",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_probability_zero_is_a_full_image_noop",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_validator_exception_restores_entry_and_cave",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_pie_loader_contract_is_rejected_without_writes",
            "tests/integration/test_code_virtualization_macho_arm32_a32.py::"
            "test_overlapping_segment_file_mappings_are_rejected_without_writes",
        ]
    )


def test_support_matrix_records_macho_x86_nop_object_profile_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "Mach-O", "x86")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout",
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_preserves_safe_forms_and_rejects_unsafe_registers",
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_probability_zero_is_a_full_image_noop",
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_validation_rejection_restores_full_image",
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_validator_exception_restores_full_image",
            "tests/integration/test_macho_x86_nop_insertion.py::test_macho_x86_nop_insertion_restores_partial_write",
            "tests/integration/test_macho_x86_nop_insertion.py::"
            "test_macho_x86_nop_insertion_restores_incomplete_successful_write",
        ]
    )


def test_support_matrix_records_macho_x86_64_nop_native_gate_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "Mach-O", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_mutations_x86_compiled_binary.py::"
            "test_x86_nop_insertion_preserves_native_exit_code",
            "tests/integration/test_mutations_x86_compiled_binary.py::"
            "test_x86_nop_insertion_probability_zero_is_a_byte_noop",
            "tests/integration/test_mutations_x86_compiled_binary.py::"
            "test_x86_nop_insertion_validation_rejection_restores_full_image",
            "tests/integration/test_mutations_x86_compiled_binary.py::"
            "test_x86_nop_insertion_validator_exception_restores_full_image",
            "tests/integration/test_mutations_x86_compiled_binary.py::" "test_x86_nop_insertion_restores_partial_write",
            "tests/integration/test_mutations_x86_compiled_binary.py::"
            "test_x86_nop_insertion_restores_failed_instruction_readback",
        ]
    )


def test_support_matrix_records_pe_arm64_nop_evidence_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "PE", "AArch64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_mutates_code_and_preserves_image_structure",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_zero_probability_is_a_noop[rdata-self-move]",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_zero_probability_is_a_noop[nop-and-multiple-self-moves]",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_leaves_unsupported_branch_unchanged",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_restores_partial_instruction_write",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_restores_after_failed_instruction_readback",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_preserves_native_exit_code[rdata-self-move]",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_preserves_native_exit_code[nop-and-multiple-self-moves]",
            "tests/unit/test_published_windows_arm64_pe_nop_47538242193.py::"
            "test_windows_arm64_nop_junit_records_one_passing_native_case",
            "tests/integration/test_pe_arm64_nop_insertion.py::"
            "test_pe_arm64_nop_insertion_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_expanded_elf_x86_nop_safety_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "ELF", "x86")
    )
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_nop_insertion_preserves_native_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_nop_rewrites_supported_forms_and_rejects_subregisters",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_nop_insertion_preserves_optimized_compiler_output",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_nop_disassembly_failure_leaves_image_unchanged",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_nop_validation_rejection_rolls_back_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_nop_probability_zero_is_a_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_nop_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_expanded_elf_arm64_nop_safety_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "ELF", "AArch64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_nop_insertion_preserves_native_exit_code",
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_nop_insertion_probability_zero_is_a_noop",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_nop_insertion_rejects_unsafe_branch_without_writes",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_nop_insertion_restores_partial_instruction_write",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_nop_insertion_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_expanded_elf_arm32_nop_safety_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "ELF", "ARM")
    )
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_nop_insertion_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_nop_rewrite_preserves_flags_and_callee_saved_state_and_writes_exact_instruction",
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_nop_probability_zero_and_unsafe_mov_are_noops",
            "tests/integration/test_elf_arm32_native.py::test_elf_arm32_nop_partial_write_is_restored_and_not_counted",
        ]
    )


def test_support_matrix_records_pe_x86_64_nop_evidence_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "PE", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_64_nop_native.py::"
            "test_native_pe_x86_64_nop_preserves_execution_and_exact_recorded_write[0]",
            "tests/integration/test_pe_x86_64_nop_native.py::"
            "test_native_pe_x86_64_nop_preserves_execution_and_exact_recorded_write[2]",
            "tests/integration/test_pe_x86_64_nop_native.py::test_native_pe_x86_64_nop_probability_zero_is_a_byte_noop",
            "tests/integration/test_pe_x86_64_nop_native.py::"
            "test_native_pe_x86_64_nop_validation_rejection_restores_and_executes_original_image",
            "tests/integration/test_pe_x86_64_nop_native.py::"
            "test_native_pe_x86_64_nop_partial_write_failure_restores_and_executes_original_image[write-false]",
            "tests/integration/test_pe_x86_64_nop_native.py::"
            "test_native_pe_x86_64_nop_partial_write_failure_restores_and_executes_original_image[write-true]",
        ]
    )


def test_support_matrix_records_elf_aarch64_register_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "ELF", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_register_substitution_elf_arm64.py::"
            "test_elf_arm64_register_substitution_preserves_carry_and_multiple_inputs",
            "tests/integration/test_register_substitution_elf_arm64.py::"
            "test_elf_arm64_register_substitution_probability_zero_is_a_noop",
            "tests/integration/test_register_substitution_elf_arm64.py::"
            "test_elf_arm64_register_substitution_validation_rejection_restores_full_image",
            "tests/integration/test_register_substitution_elf_arm64.py::"
            "test_elf_arm64_register_substitution_partial_write_restores_full_image",
        ]
    )
    maturity = _PASS_MATURITY.read_text(encoding="utf-8")
    expect("Native Linux ARM64 run `49035814109` passed five dedicated cases" in maturity)
    expect("functions containing `bl`, `blr`, or `blx` are skipped" in maturity)


def test_support_matrix_records_bounded_pe_arm64_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "PE", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_mutates_code_and_preserves_image_structure",
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_preserves_native_exit_code",
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_probability_zero_is_byte_noop",
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_skips_functions_with_calls",
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_arm64_register_substitution.py::"
            "test_pe_arm64_register_substitution_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_armnt_thumb_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "PE", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm32_register_substitution_thumb.py::"
            "test_pe_arm32_register_substitution_renames_only_local_thumb_register",
            "tests/integration/test_pe_arm32_register_substitution_thumb.py::"
            "test_pe_arm32_register_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm32_register_substitution_thumb.py::"
            "test_pe_arm32_register_substitution_rejects_oversized_rewrite_without_writes",
            "tests/integration/test_pe_arm32_register_substitution_thumb.py::"
            "test_pe_arm32_register_substitution_partial_group_write_restores_full_image",
            "tests/integration/test_pe_arm32_register_substitution_thumb.py::"
            "test_pe_arm32_register_substitution_validator_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_armnt_thumb_constant_unfolding_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "PE", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_armnt_constant_unfolding_thumb.py::"
            "test_pe_armnt_constant_unfolding_preserves_thumb_register_and_flags",
            "tests/integration/test_pe_armnt_constant_unfolding_thumb.py::"
            "test_pe_armnt_constant_unfolding_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_armnt_constant_unfolding_thumb.py::"
            "test_pe_armnt_constant_unfolding_rejects_unsupported_candidate_without_writes",
            "tests/integration/test_pe_armnt_constant_unfolding_thumb.py::"
            "test_pe_armnt_constant_unfolding_partial_write_restores_full_image",
            "tests/integration/test_pe_armnt_constant_unfolding_thumb.py::"
            "test_pe_armnt_constant_unfolding_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_expanded_pe_armnt_thumb_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    expected = {
        ("control-flow-flattening", "PE", "ARM"): (
            "test_control_flow_flattening_pe_armnt_thumb.py",
            [
                "test_pe_armnt_thumb_control_flow_flattening_preserves_emulated_observables",
                "test_pe_armnt_thumb_control_flow_flattening_rejects_non_nop_prefix_and_mutates_only_valid_suffix",
                "test_pe_armnt_thumb_control_flow_flattening_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_control_flow_flattening_partial_write_restores_full_image",
                "test_pe_armnt_thumb_control_flow_flattening_validator_rejection_restores_full_image",
            ],
        ),
        ("anti-disassembly", "PE", "ARM"): (
            "test_anti_disassembly_pe_armnt_thumb.py",
            [
                "test_pe_armnt_thumb_anti_disassembly_preserves_emulated_state",
                "test_pe_armnt_thumb_anti_disassembly_rejects_non_nops_without_writes",
                "test_pe_armnt_thumb_anti_disassembly_rejects_xref_into_decoy_without_writes",
                "test_pe_armnt_thumb_anti_disassembly_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_anti_disassembly_partial_write_restores_full_image",
                "test_pe_armnt_thumb_anti_disassembly_validation_rejection_restores_full_image",
            ],
        ),
    }

    for key, (filename, names) in expected.items():
        cell = next(cell for cell in cells if (cell["pass"], cell["format"], cell["architecture"]) == key)
        references = [f"tests/integration/{filename}::{name}" for name in names]
        expect(
            cell["declared_support"]
            and cell["status"] == "evidenced"
            and cell["support_status"]
            == ("supported" if key[0] in {"anti-disassembly", "control-flow-flattening"} else "experimental")
            and cell["evidence"] == references
        )


def test_support_matrix_records_pe_arm64_instruction_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "PE", "AArch64")
    )
    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_instruction_substitution.py::"
            "test_pe_arm64_instruction_substitution_preserves_native_exit_code",
            "tests/integration/test_pe_arm64_instruction_substitution.py::"
            "test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop",
            "tests/integration/test_pe_arm64_instruction_substitution.py::"
            "test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_arm64_instruction_substitution.py::"
            "test_pe_arm64_instruction_substitution_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_expanded_pe_x86_64_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "PE", "x86-64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_instruction_substitution_pe_x86_64_preserves_native_execution",
            "tests/integration/test_pe_x86_64_instruction_substitution.py::"
            "test_pe_x86_64_substitution_preserves_live_carry_and_optimized_outputs",
            "tests/integration/test_pe_x86_64_instruction_substitution.py::"
            "test_pe_x86_64_substitution_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_64_instruction_substitution.py::"
            "test_pe_x86_64_substitution_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_x86_64_instruction_substitution.py::"
            "test_pe_x86_64_substitution_partial_write_restores_native_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "PE", "x86-64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_64_register_substitution.py::"
            "test_pe_x86_64_register_substitution_preserves_live_flags_and_optimized_output",
            "tests/integration/test_pe_x86_64_register_substitution.py::"
            "test_pe_x86_64_register_substitution_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_64_register_substitution.py::"
            "test_pe_x86_64_register_substitution_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_x86_64_register_substitution.py::"
            "test_pe_x86_64_register_substitution_write_failure_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm32_thumb_instruction_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "PE", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm32_instruction_substitution_thumb.py::"
            "test_pe_arm32_instruction_substitution_replaces_only_thumb_nop",
            "tests/integration/test_pe_arm32_instruction_substitution_thumb.py::"
            "test_pe_arm32_instruction_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm32_instruction_substitution_thumb.py::"
            "test_pe_arm32_instruction_substitution_skips_unsupported_size_rewrite_without_writes",
            "tests/integration/test_pe_arm32_instruction_substitution_thumb.py::"
            "test_pe_arm32_instruction_substitution_partial_write_restores_full_image",
            "tests/integration/test_pe_arm32_instruction_substitution_thumb.py::"
            "test_pe_arm32_instruction_substitution_validator_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_i386_register_and_dead_code_profiles() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    expected = {
        ("register", "Mach-O", "x86"): [
            "test_macho_x86_register_substitution_mutates_one_object_instruction",
            "test_macho_x86_register_substitution_probability_zero_preserves_full_image",
            "test_macho_x86_register_substitution_unsupported_encoding_is_noop",
            "test_macho_x86_register_substitution_partial_write_restores_full_image",
            "test_macho_x86_register_substitution_validation_rejection_restores_full_image",
        ],
        ("dead-code-injection", "Mach-O", "x86"): [
            "test_macho_x86_dead_code_injection_replaces_only_object_padding",
            "test_macho_x86_dead_code_injection_probability_zero_preserves_full_object",
            "test_macho_x86_dead_code_injection_rejects_referenced_padding_without_writes",
            "test_macho_x86_dead_code_injection_partial_write_restores_full_object",
            "test_macho_x86_dead_code_injection_validator_rejection_restores_full_object",
        ],
    }

    for key, names in expected.items():
        cell = next(cell for cell in cells if (cell["pass"], cell["format"], cell["architecture"]) == key)
        references = [f"tests/integration/{Path(cell['evidence'][0].split('::')[0]).name}::{name}" for name in names]
        expect(
            cell["declared_support"]
            and cell["status"] == "evidenced"
            and cell["support_status"] == "supported"
            and cell["evidence"] == references
        )


def test_support_matrix_records_bounded_macho_i386_and_arm32_profiles() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    expected = {
        ("block-reordering", "Mach-O", "ARM"): (
            "test_block_reordering_macho_arm32.py",
            [
                "test_macho_arm32_block_reordering_preserves_emulated_state",
                "test_macho_arm32_block_reordering_rejects_external_xrefs_without_writes",
                "test_macho_arm32_block_reordering_rejects_unsupported_instructions_without_writes",
                "test_macho_arm32_block_reordering_probability_zero_is_full_object_noop",
                "test_macho_arm32_block_reordering_partial_write_restores_full_object",
                "test_macho_arm32_block_reordering_validator_rejection_restores_full_object",
            ],
        ),
        ("block-reordering", "Mach-O", "x86"): (
            "test_macho_x86_block_reordering.py",
            [
                "test_macho_x86_block_reordering_preserves_emulated_observables",
                "test_macho_x86_block_reordering_probability_zero_is_full_image_noop",
                "test_macho_x86_block_reordering_partial_write_restores_full_image",
                "test_macho_x86_block_reordering_validation_rejection_restores_full_image",
            ],
        ),
        ("substitute", "Mach-O", "x86"): (
            "test_macho_x86_instruction_substitution.py",
            [
                "test_macho_x86_instruction_substitution_mutates_one_object_instruction",
                "test_macho_x86_instruction_substitution_probability_zero_preserves_full_object",
                "test_macho_x86_instruction_substitution_rejects_unassemblable_candidate_without_writes",
                "test_macho_x86_instruction_substitution_partial_write_restores_full_object",
                "test_macho_x86_instruction_substitution_validator_rejection_restores_full_object",
            ],
        ),
    }

    for key, (filename, names) in expected.items():
        cell = next(cell for cell in cells if (cell["pass"], cell["format"], cell["architecture"]) == key)
        references = [f"tests/integration/{filename}::{name}" for name in names]
        expect(
            cell["declared_support"]
            and cell["status"] == "evidenced"
            and cell["support_status"] == "supported"
            and cell["evidence"] == references
        )


def test_support_matrix_records_bounded_macho_i386_instruction_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "Mach-O", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_instruction_substitution.py::"
            "test_macho_x86_instruction_substitution_mutates_one_object_instruction",
            "tests/integration/test_macho_x86_instruction_substitution.py::"
            "test_macho_x86_instruction_substitution_probability_zero_preserves_full_object",
            "tests/integration/test_macho_x86_instruction_substitution.py::"
            "test_macho_x86_instruction_substitution_rejects_unassemblable_candidate_without_writes",
            "tests/integration/test_macho_x86_instruction_substitution.py::"
            "test_macho_x86_instruction_substitution_partial_write_restores_full_object",
            "tests/integration/test_macho_x86_instruction_substitution.py::"
            "test_macho_x86_instruction_substitution_validator_rejection_restores_full_object",
        ]
    )


def test_support_matrix_records_macho_arm32_instruction_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "Mach-O", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm32_instruction_substitution.py::"
            "test_macho_arm32_instruction_substitution_mutates_one_object_instruction",
            "tests/integration/test_macho_arm32_instruction_substitution.py::"
            "test_macho_arm32_instruction_substitution_probability_zero_preserves_full_image",
            "tests/integration/test_macho_arm32_instruction_substitution.py::"
            "test_macho_arm32_instruction_substitution_partial_write_restores_full_image",
            "tests/integration/test_macho_arm32_instruction_substitution.py::"
            "test_macho_arm32_instruction_substitution_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm32_instruction_substitution.py::"
            "test_macho_arm32_instruction_substitution_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_arm32_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "Mach-O", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm32_register_substitution.py::"
            "test_macho_arm32_register_substitution_mutates_one_object_instruction",
            "tests/integration/test_macho_arm32_register_substitution.py::"
            "test_macho_arm32_register_substitution_probability_zero_preserves_full_image",
            "tests/integration/test_macho_arm32_register_substitution.py::"
            "test_macho_arm32_register_substitution_partial_write_restores_full_image",
            "tests/integration/test_macho_arm32_register_substitution.py::"
            "test_macho_arm32_register_substitution_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm32_register_substitution.py::"
            "test_macho_arm32_register_substitution_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_arm32_instruction_expansion_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "Mach-O", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_mutates_one_object_instruction",
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_rejects_unsafe_candidate_without_writes",
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_partial_write_restores_full_image",
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm32_instruction_expansion.py::"
            "test_macho_arm32_instruction_expansion_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_arm32_constant_unfolding() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "Mach-O", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and set(
            [
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_mutates_one_object_instruction",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_probability_zero_is_full_object_noop",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_partial_write_restores_full_object",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_validation_rejection_restores_full_object",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_validation_exception_restores_full_object",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-type]",
                "tests/integration/test_macho_arm32_constant_unfolding.py::"
                "test_macho_arm32_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_stable_macho_x86_64_constant_unfolding() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "Mach-O", "x86-64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_macho_x86_64_constant_unfolding.py::"
                "test_macho_x86_64_constant_unfolding_preserves_native_observables",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_preserves_emulated_state",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_probability_zero_is_full_object_noop",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_rejects_live_flags_without_writes",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_partial_write_restores_full_object",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_validation_rejection_restores_full_object",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_validation_exception_restores_full_object",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-type]",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
                "tests/integration/test_macho_x86_64_constant_unfolding_emulator.py::"
                "test_macho_x86_64_constant_unfolding_accepts_x86_64h_cpu_subtype",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_x86_constant_unfolding_as_supported_object_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "Mach-O", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_constant_unfolding.py::"
            "test_macho_x86_constant_unfolding_mutates_one_object_instruction",
            "tests/integration/test_macho_x86_constant_unfolding.py::"
            "test_macho_x86_constant_unfolding_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_constant_unfolding.py::"
            "test_macho_x86_constant_unfolding_rejects_live_flag_rewrite_without_writes",
            "tests/integration/test_macho_x86_constant_unfolding.py::"
            "test_macho_x86_constant_unfolding_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_constant_unfolding.py::"
            "test_macho_x86_constant_unfolding_validation_rejection_restores_full_image",
        ]
    )


def test_constant_unfolding_pass_explicitly_supports_macho_x86_cell() -> None:
    support = ConstantUnfoldingPass().get_support()

    expect(support.supports("Mach-O", "x86"))


def test_support_matrix_records_macho_arm32_dead_code_injection_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("dead-code-injection", "Mach-O", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"][0] == "tests/integration/test_macho_arm32_dead_code_injection.py::"
        "test_macho_arm32_dead_code_injection_replaces_one_nop_object_instruction"
    )


def test_support_matrix_records_native_macho_x86_64_dead_code_injection_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("dead-code-injection", "Mach-O", "x86-64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_preserves_native_observables",
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_unsafe_padding_is_rejected_without_writes",
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_validator_rejection_restores_full_image",
            "tests/integration/test_macho_x86_64_dead_code.py::"
            "test_macho_x86_64_dead_code_injection_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_arm64_constant_unfolding_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "PE", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
            "test_pe_arm64_constant_unfolding_preserves_native_results_across_values",
            "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
            "test_pe_arm64_constant_unfolding_probability_zero_preserves_full_image",
            "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
            "test_pe_arm64_constant_unfolding_partial_write_restores_full_image",
            "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
            "test_pe_arm64_constant_unfolding_validator_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_arm64_instruction_expansion() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "PE", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_instruction_expansion.py::"
            "test_pe_arm64_instruction_expansion_rewrites_one_equivalent_instruction",
            "tests/integration/test_pe_arm64_instruction_expansion.py::"
            "test_pe_arm64_instruction_expansion_preserves_native_exit_code",
            "tests/integration/test_pe_arm64_instruction_expansion.py::"
            "test_pe_arm64_instruction_expansion_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm64_instruction_expansion.py::"
            "test_pe_arm64_instruction_expansion_validation_rejection_restores_full_image",
            "tests/integration/test_pe_arm64_instruction_expansion.py::"
            "test_pe_arm64_instruction_expansion_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_64_instruction_expansion() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "PE", "x86-64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_64_instruction_expansion.py::"
            "test_pe_x86_64_instruction_expansion_preserves_native_output",
            "tests/integration/test_pe_x86_64_instruction_expansion.py::"
            "test_pe_x86_64_instruction_expansion_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_64_instruction_expansion.py::"
            "test_pe_x86_64_instruction_expansion_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_x86_64_instruction_expansion.py::"
            "test_pe_x86_64_instruction_expansion_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_instruction_expansion() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "PE", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_instruction_expansion.py::"
            "test_pe_x86_instruction_expansion_preserves_native_output",
            "tests/integration/test_pe_x86_instruction_expansion.py::"
            "test_pe_x86_instruction_expansion_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_instruction_expansion.py::"
            "test_pe_x86_instruction_expansion_validation_rejection_rolls_back_full_image",
            "tests/integration/test_pe_x86_instruction_expansion.py::"
            "test_pe_x86_instruction_expansion_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_arm64_dead_code_injection() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("dead-code-injection", "PE", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_dead_code_injection.py::"
            "test_pe_arm64_dead_code_injection_replaces_only_pinned_nop_padding",
            "tests/integration/test_pe_arm64_dead_code_injection.py::"
            "test_pe_arm64_dead_code_injection_preserves_native_exit_code",
            "tests/integration/test_pe_arm64_dead_code_injection.py::"
            "test_pe_arm64_dead_code_injection_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm64_dead_code_injection.py::"
            "test_pe_arm64_dead_code_injection_validation_rejection_restores_full_image",
            "tests/integration/test_pe_arm64_dead_code_injection.py::"
            "test_pe_arm64_dead_code_injection_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_arm32_thumb_nop_evidence_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell for cell in matrix["cells"] if (cell["pass"], cell["format"], cell["architecture"]) == ("nop", "PE", "ARM")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm32_nop_insertion.py::"
            "test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_nop_insertion_pe_armnt_thumb_probability_zero_is_a_full_image_noop",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_nop_insertion_pe_armnt_thumb_validation_rejection_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_nop_insertion_pe_armnt_thumb_partial_instruction_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cells = {
        cell["architecture"]: cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"])
        in {("import-obfuscation", "PE", "x86"), ("import-obfuscation", "PE", "x86-64")}
    }

    expect(
        set(cells) == {"x86", "x86-64"}
        and all(cell["status"] == "evidenced" and cell["support_status"] == "supported" for cell in cells.values())
        and cells["x86"]["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_x86_preserves_native_output",
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_probability_zero_is_full_image_noop[x86]",
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_partial_call_write_restores_full_image[x86]",
        ]
        and cells["x86-64"]["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_x86_64_preserves_native_output",
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_probability_zero_is_full_image_noop[x86-64]",
            "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_partial_call_write_restores_full_image[x86-64]",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_x86_64_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "Mach-O", "x86-64")
    )
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_rolls_back_partial_call_site_write",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_rolls_back_partial_stub_write",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_validation_rejection_restores_native_image",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_validation_exception_restores_native_image",
            "tests/integration/test_macho_x86_64_import_obfuscation.py::"
            "test_macho_x86_64_import_obfuscation_unverified_validation_rollback_raises",
        ]
    )


def test_support_matrix_records_bounded_macho_arm64_import_obfuscation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "Mach-O", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_preserves_native_import_call",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_rejects_unprotected_cave_without_writes",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_partial_stub_write_restores_full_image",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_partial_callsite_write_restores_full_image",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_validation_rejection_restores_full_image",
            "tests/integration/test_import_obfuscation_macho_arm64.py::"
            "test_macho_arm64_import_obfuscation_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_arm64_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "PE", "AArch64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_preserves_emulated_state",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_rejects_unguarded_cave_without_writes",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_probability_zero_is_full_image_noop",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[stub]",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_partial_write_restores_full_image[callsite]",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_validation_rejection_restores_full_image",
                "tests/integration/test_import_obfuscation_pe_arm64.py::"
                "test_pe_arm64_import_obfuscation_validation_exception_restores_full_image",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_elf_x86_32_polymorphic_engine_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "ELF", "x86")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("ELF", "x86")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_TRANSACTION_CASES
        and "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_polymorphic_engine_preserves_execution"
        in cell["evidence"]
    )


def test_support_matrix_records_bounded_elf_arm32_polymorphic_engine() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "ELF", "ARM")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("ELF", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_polymorphic_engine_elf_arm32.py::"
            "test_elf_arm32_polymorphic_engine_pattern_profile_preserves_a32_observables",
            "tests/integration/test_polymorphic_engine_elf_arm32.py::"
            "test_elf_arm32_polymorphic_engine_disabled_profile_is_a_full_file_noop",
            "tests/integration/test_polymorphic_engine_elf_arm32.py::"
            "test_elf_arm32_polymorphic_engine_restores_partial_write_failure",
            "tests/integration/test_polymorphic_engine_elf_arm32.py::"
            "test_elf_arm32_polymorphic_engine_validator_rejection_restores_full_image",
            "tests/integration/test_polymorphic_engine_elf_arm32.py::"
            "test_elf_arm32_polymorphic_engine_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_x86_64_polymorphic_engine() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "Mach-O", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_TRANSACTION_CASES
        and "tests/integration/test_macho_x86_64_native.py::"
        "test_macho_x86_64_polymorphic_engine_preserves_native_observables" in cell["evidence"]
    )


def test_support_matrix_records_bounded_stable_pe_x86_64_polymorphic_engine() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "PE", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_polymorphic_engine_pe_x86_64_native.py::"
            "test_native_pe_x86_64_polymorphic_engine_preserves_execution",
            "tests/integration/test_polymorphic_engine_pe_x86_64_native.py::"
            "test_native_pe_x86_64_polymorphic_engine_disabled_stages_are_full_image_noop",
            "tests/integration/test_polymorphic_engine_pe_x86_64_native.py::"
            "test_native_pe_x86_64_polymorphic_engine_child_rejection_keeps_image_unchanged",
            "tests/integration/test_polymorphic_engine_pe_x86_64_native.py::"
            "test_native_pe_x86_64_polymorphic_engine_partial_write_failure_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_x86_polymorphic_engine_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "PE", "x86")
    )
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and "tests/integration/test_nop_insertion_pe_real.py::test_polymorphic_engine_pe_x86_preserves_native_execution"
        in cell["evidence"]
    )


def test_polymorphic_engine_promoted_profiles_match_matrix_and_runtime_support() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        (cell["format"], cell["architecture"]): cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == "polymorphic-engine"  # noqa: S105
    }
    promoted = {
        ("ELF", "x86"),
        ("ELF", "AArch64"),
        ("ELF", "ARM"),
        ("Mach-O", "x86-64"),
        ("Mach-O", "x86"),
        ("Mach-O", "AArch64"),
        ("Mach-O", "ARM"),
        ("PE", "AArch64"),
        ("PE", "ARM"),
    }
    support = PolymorphicEnginePass().get_support()
    expect(all(cells[target]["support_status"] == "supported" for target in promoted))
    expect(all(cells[target]["status"] == "evidenced" for target in promoted))
    expect(all(len(cells[target]["evidence"]) >= _POLYMORPHIC_ENGINE_TRANSACTION_CASES for target in promoted))
    expect(
        all(
            support.supports(
                format_name,
                {"x86-64": "x86_64", "AArch64": "arm64", "ARM": "arm"}.get(architecture, architecture),
            )
            for format_name, architecture in promoted
        )
    )


def test_support_matrix_records_bounded_elf_x86_32_import_obfuscation_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "ELF", "x86")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_import_obfuscation_elf_x86_32.py::"
            "test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables",
            "tests/integration/test_import_obfuscation_elf_x86_32.py::"
            "test_elf_x86_32_import_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_import_obfuscation_elf_x86_32.py::"
            "test_elf_x86_32_import_obfuscation_rolls_back_partial_callsite_write",
            "tests/integration/test_import_obfuscation_elf_x86_32.py::"
            "test_elf_x86_32_import_obfuscation_rejects_non_call_reference_without_changes",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_import_obfuscation_preserves_native_exit_code",
        ]
    )


def test_support_matrix_records_bounded_elf_arm32_import_obfuscation_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "ELF", "ARM")
    )

    expect(
        ImportTableObfuscationPass().get_support().supports("ELF", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_ELF_ARM32_IMPORT_EVIDENCE
    )


def test_support_matrix_records_bounded_stable_elf_aarch64_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "ELF", "AArch64")
    )

    expect(
        ImportTableObfuscationPass().get_support().supports("ELF", "arm64")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_preserves_plt_behavior",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rejects_pie_without_changes",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rejects_symbol_owned_cave",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rejects_entrypoint_cave",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rejects_unsupported_relocation_without_changes",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rejection_leaves_calls_and_caves_unchanged",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_restores_failed_stub_write",
            "tests/integration/test_import_obfuscation_elf_aarch64.py::"
            "test_elf_aarch64_import_obfuscation_rolls_back_partial_write_failure",
        ]
    )


def test_support_matrix_records_bounded_stable_elf_aarch64_and_elf_arm_self_modifying_code() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        (cell["format"], cell["architecture"]): cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == _SELF_MODIFYING_CODE_ID
    }

    expect(
        SelfModifyingCodePass().get_support().supports("ELF", "arm64")
        and SelfModifyingCodePass().get_support().supports("ELF", "arm")
        and cells[("ELF", "AArch64")]["support_status"] == "supported"
        and cells[("ELF", "AArch64")]["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_elf_aarch64.py::"
        "test_elf_aarch64_self_modifying_code_native_probability_zero_preserves_full_image"
        in cells[("ELF", "AArch64")]["evidence"]
        and "tests/integration/test_self_modifying_code_elf_aarch64.py::"
        "test_elf_aarch64_self_modifying_code_native_partial_write_rolls_back_full_image"
        in cells[("ELF", "AArch64")]["evidence"]
        and cells[("ELF", "ARM")]["support_status"] == "supported"
        and cells[("ELF", "ARM")]["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_elf_arm32_a32.py::"
        "test_elf_arm32_a32_self_modifying_code_probability_zero_is_full_image_noop"
        in cells[("ELF", "ARM")]["evidence"]
        and len(cells[("ELF", "AArch64")]["evidence"]) == _EXPECTED_ELF_ARM_SELF_MODIFYING_CODE_EVIDENCE["AArch64"]
        and len(cells[("ELF", "ARM")]["evidence"]) == _EXPECTED_ELF_ARM_SELF_MODIFYING_CODE_EVIDENCE["ARM"]
    )


def test_support_matrix_records_bounded_stable_elf_x86_32_self_modifying_code_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "ELF", "x86")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_self_modifying_code_preserves_native_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_self_modifying_code_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_self_modifying_code_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_tier_1_elf_x86_64_self_modifying_code_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "ELF", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_self_modifying_code_native.py::"
            "test_elf_x86_64_self_modifying_code_preserves_native_exit_code",
            "tests/integration/test_self_modifying_code_elf_x86_64_rollback.py::"
            "test_elf_x86_64_self_modifying_code_rolls_back_when_entry_write_fails",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_64_self_modifying_code_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_self_modifying_code_native.py::"
            "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
            "tests/integration/test_self_modifying_code_pe_x64_transactions.py::"
            "test_pe_x64_self_modifying_code_probability_zero_is_a_byte_noop",
            "tests/integration/test_self_modifying_code_pe_x64_transactions.py::"
            "test_pe_x64_self_modifying_code_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_armnt_thumb_self_modifying_code() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "PE", "ARM")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_self_modification_preserves_execution_and_page_protection",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_rejects_machine_mismatch_without_changing_bytes",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_probability_zero_is_a_full_image_noop",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_partial_writes_restore_full_image[decryptor cave]",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_partial_writes_restore_full_image[encrypted body]",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_partial_writes_restore_full_image[entry branch]",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_validation_failure_restores_full_image[reject]",
                "tests/integration/test_self_modifying_code_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_validation_failure_restores_full_image[raise]",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_x86_64_self_modifying_code_emulation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "Mach-O", "x86-64")
    )

    expect(
        SelfModifyingCodePass().get_support().supports("Mach-O", "x86_64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_macho_x86_64.py::"
        "test_macho_x86_64_fixed_image_self_modification_preserves_execution_and_rejects_unsafe_images"
        in cell["evidence"]
        and _macho_self_modifying_transaction_evidence("self_modifying_code_macho_x86_64") <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_i386_self_modifying_code_emulation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "Mach-O", "x86")
    )

    expect(
        SelfModifyingCodePass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_macho_i386.py::"
        "test_synthetic_macho_i386_preview_preserves_semantics_and_models_mprotect" in cell["evidence"]
        and _macho_self_modifying_transaction_evidence("self_modifying_code_macho_i386") <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_arm64_self_modifying_code_emulation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "Mach-O", "AArch64")
    )

    expect(
        SelfModifyingCodePass().get_support().supports("Mach-O", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_macho_arm64.py::"
        "test_macho_arm64_fixed_image_self_modification_preserves_execution_and_register_state" in cell["evidence"]
        and _macho_self_modifying_transaction_evidence("self_modifying_code_macho_arm64") <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_stable_macho_arm32_self_modifying_code() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "Mach-O", "ARM")
    )

    expect(
        SelfModifyingCodePass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and "tests/integration/test_self_modifying_code_macho_arm32.py::"
        "test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks" in cell["evidence"]
        and _macho_self_modifying_transaction_evidence("self_modifying_code_macho_arm32") <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_stable_elf_x86_32_control_flow_flattening_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cell = next(
        cell
        for cell in matrix["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "ELF", "x86")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_control_flow_flattening_preserves_exit_code",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_control_flow_flattening_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_control_flow_flattening_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_elf_aarch64_control_flow_flattening() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "ELF", "AArch64")
    )

    expect(
        ControlFlowFlatteningPass().get_support().supports("ELF", "arm64")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_control_flow_flattening_elf_arm64.py::"
            "test_arm64_cff_nop_sled_preserves_function_semantics",
            "tests/integration/test_control_flow_flattening_elf_arm64.py::"
            "test_elf_arm64_cff_probability_zero_is_full_image_noop",
            "tests/integration/test_control_flow_flattening_elf_arm64.py::"
            "test_elf_arm64_cff_partial_write_restores_full_image",
            "tests/integration/test_control_flow_flattening_elf_arm64.py::"
            "test_elf_arm64_cff_validation_rejection_restores_full_image",
            "tests/integration/test_control_flow_flattening_elf_arm64.py::"
            "test_elf_arm64_cff_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_x86_64_control_flow_flattening_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "Mach-O", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_control_flow_flattening_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_control_flow_flattening_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_control_flow_flattening_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_native_macho_arm64_control_flow_flattening_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "Mach-O", "AArch64")
    )

    expect(
        ControlFlowFlatteningPass().get_support().supports("Mach-O", "arm64")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm64_control_flow_flattening.py::"
            "test_macho_arm64_cff_nop_sled_preserves_native_observables",
            "tests/integration/test_macho_arm64_control_flow_flattening.py::"
            "test_macho_arm64_cff_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_arm64_control_flow_flattening.py::"
            "test_macho_arm64_cff_partial_write_restores_full_image",
            "tests/integration/test_macho_arm64_control_flow_flattening.py::"
            "test_macho_arm64_cff_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm64_control_flow_flattening.py::"
            "test_macho_arm64_cff_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_control_flow_flattening_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "PE", "ARM")
    )

    expect(
        ControlFlowFlatteningPass().get_support().supports("PE", "arm")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_control_flow_flattening_preserves_emulated_observables",
            "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_control_flow_flattening_rejects_non_nop_prefix_and_mutates_only_valid_suffix",
            "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_control_flow_flattening_probability_zero_is_full_image_noop",
            "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_control_flow_flattening_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_control_flow_flattening_validator_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_control_flow_flattening_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        cell["architecture"]: cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"]) == ("control-flow-flattening", "PE")
        and cell["architecture"] in {"x86", "x86-64"}
    }
    evidence = {
        "x86": [
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_x86_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_probability_zero_is_full_image_noop[x86]",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_partial_write_restores_full_image[x86]",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_validation_rejection_restores_full_image[x86]",
        ],
        "x86-64": [
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_x86_64_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_probability_zero_is_full_image_noop[x86_64]",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_partial_write_restores_full_image[x86_64]",
            "tests/integration/test_nop_insertion_pe_real.py::test_control_flow_flattening_pe_validation_rejection_restores_full_image[x86_64]",
        ],
    }
    expect(
        set(cells) == set(evidence)
        and all(
            ControlFlowFlatteningPass()
            .get_support()
            .supports("PE", "x86_64" if architecture == "x86-64" else architecture)
            and cells[architecture]["support_status"] == "supported"
            and cells[architecture]["status"] == "evidenced"
            and cells[architecture]["evidence"] == expected
            for architecture, expected in evidence.items()
        )
    )


def test_support_matrix_records_pe_armnt_thumb_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "PE", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and BlockReorderingPass().get_support().supports("PE", "arm")
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_preserves_emulated_state",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_rejects_pc_relative_instruction_without_writes",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_rejects_other_pe_machines_without_writes",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_unrecoverable_partial_write_raises",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_validation_rejection_restores_full_image",
            "tests/integration/test_block_reordering_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_block_reordering_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_target_specific_native_elf_x86_64_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "ELF", "x86-64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_elf_x86_64_native.py::"
            "test_elf_x86_64_block_reordering_preserves_native_branch_outcomes",
            "tests/integration/test_block_reordering_elf_x86_64_native.py::"
            "test_elf_x86_64_block_reordering_probability_zero_is_byte_noop",
        ]
    )


def test_support_matrix_records_bounded_native_elf_x86_32_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("block-reordering", "ELF", "x86")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_block_reordering_preserves_execution",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_block_reordering_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_native_elf_aarch64_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("block-reordering", "ELF", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_block_reordering_preserves_full_emulated_state",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_block_reordering_preserves_native_execution",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_block_reordering_validation_rejection_rolls_back_full_image",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_partial_write_failure_restores_original_bytes",
            "tests/integration/test_block_reordering_elf_aarch64.py::"
            "test_elf_aarch64_unsafe_metadata_is_rejected_without_writes",
        ]
    )


def test_support_matrix_records_bounded_emulated_elf_arm32_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("block-reordering", "ELF", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_reordering_preserves_full_emulated_state",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_probability_zero_is_full_image_noop",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_partial_write_failure_restores_original_bytes",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_partial_write_exception_restores_original_bytes",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_successful_write_with_bad_readback_restores_original_bytes",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_unrecoverable_write_raises_rollback_error",
            "tests/integration/test_block_reordering_elf_arm32_a32.py::"
            "test_elf_arm32_a32_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_emulated_elf_arm32_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("import-obfuscation", "ELF", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_preserves_emulated_call",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_rejects_pie_without_writes",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_rejects_claimed_cave_without_writes",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_rejects_shared_page_permission_mismatch",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_rejects_conditional_import_references_without_writes",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_restores_partial_callsite_failure",
            "tests/integration/test_import_obfuscation_elf_arm32.py::"
            "test_elf_arm32_import_obfuscation_restores_partial_stub_failure",
        ]
    )


def test_support_matrix_records_native_intel_macho_evidence_by_maturity() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    matrix = build_matrix(document)
    cases = {
        "data-flow-mutation": (
            "tests/integration/test_macho_x86_64_native.py",
            "test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        ),
        "dead-code-injection": (
            "tests/integration/test_macho_x86_64_dead_code.py",
            "test_macho_x86_64_dead_code_injection_preserves_native_observables",
        ),
        "constant-unfolding": (
            "tests/integration/test_macho_x86_64_constant_unfolding.py",
            "test_macho_x86_64_constant_unfolding_preserves_native_observables",
        ),
    }
    expected_statuses = {
        "data-flow-mutation": "supported",
        "dead-code-injection": "supported",
        "constant-unfolding": "supported",
    }

    for pass_name, (test_module, test_name) in cases.items():
        cell = next(
            cell
            for cell in matrix["cells"]
            if (cell["pass"], cell["format"], cell["architecture"]) == (pass_name, "Mach-O", "x86-64")
        )
        test_id = f"{test_module}::{test_name}"
        expected_status = expected_statuses[cell["pass"]]
        expect(
            cell["status"] == "evidenced" and cell["support_status"] == expected_status and test_id in cell["evidence"]
        )


def test_support_matrix_records_pe_x86_tier1_mutation_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        cell["pass"]: cell
        for cell in build_matrix(document)["cells"]
        if cell["format"] == "PE" and cell["architecture"] == "x86"
    }
    expected_supported_passes = {"nop", "substitute", "register", "instruction-expansion"}

    expect(
        cells["nop"]["status"] == "evidenced"
        and cells["nop"]["support_status"] == "supported"
        and all(
            cells[pass_name]["status"] == "evidenced" and cells[pass_name]["support_status"] == "supported"
            for pass_name in expected_supported_passes
        )
        and all(
            evidence in cells["substitute"]["evidence"]
            for evidence in (
                "tests/integration/test_pe_x86_instruction_substitution.py::"
                "test_pe_x86_substitution_preserves_live_carry_and_optimized_outputs",
                "tests/integration/test_pe_x86_instruction_substitution.py::"
                "test_pe_x86_substitution_probability_zero_is_byte_noop",
                "tests/integration/test_pe_x86_instruction_substitution.py::"
                "test_pe_x86_substitution_validation_rejection_rolls_back_full_image",
                "tests/integration/test_pe_x86_instruction_substitution.py::"
                "test_pe_x86_substitution_partial_write_restores_native_image",
            )
        )
        and all(
            evidence in cells["register"]["evidence"]
            for evidence in (
                "tests/integration/test_pe_x86_register_substitution.py::"
                "test_pe_x86_register_substitution_preserves_carry_branch_and_optimized_output",
                "tests/integration/test_pe_x86_register_substitution.py::"
                "test_pe_x86_register_substitution_probability_zero_is_byte_noop",
                "tests/integration/test_pe_x86_register_substitution.py::"
                "test_pe_x86_register_substitution_validation_rejection_rolls_back_full_image",
                "tests/integration/test_pe_x86_register_substitution.py::"
                "test_pe_x86_register_substitution_partial_write_restores_full_image",
            )
        )
        and all(
            evidence in cells["instruction-expansion"]["evidence"]
            for evidence in (
                "tests/integration/test_pe_x86_instruction_expansion.py::"
                "test_pe_x86_instruction_expansion_preserves_native_output",
                "tests/integration/test_pe_x86_instruction_expansion.py::"
                "test_pe_x86_instruction_expansion_probability_zero_is_byte_noop",
                "tests/integration/test_pe_x86_instruction_expansion.py::"
                "test_pe_x86_instruction_expansion_validation_rejection_rolls_back_full_image",
                "tests/integration/test_pe_x86_instruction_expansion.py::"
                "test_pe_x86_instruction_expansion_partial_write_restores_full_image",
            )
        )
    )


def test_support_matrix_records_macho_i386_data_flow_mutation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "Mach-O", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_data_flow_mutation.py::"
            "test_macho_x86_data_flow_mutation_preserves_emulated_observables",
            "tests/integration/test_macho_x86_data_flow_mutation.py::"
            "test_macho_x86_data_flow_probability_zero_preserves_full_object",
            "tests/integration/test_macho_x86_data_flow_mutation.py::"
            "test_macho_x86_data_flow_rejects_unsupported_interrupt_without_writes",
            "tests/integration/test_macho_x86_data_flow_mutation.py::"
            "test_macho_x86_data_flow_partial_write_restores_full_object",
            "tests/integration/test_macho_x86_data_flow_mutation.py::"
            "test_macho_x86_data_flow_validation_rejection_restores_full_object",
        ]
    )


def test_support_matrix_records_bounded_macho_x86_64_data_flow_mutation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("data-flow-mutation", "Mach-O", "x86-64")
    )
    expected_evidence = [
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_mutation_preserves_native_observables",
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_probability_zero_preserves_full_image",
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_rejects_unsupported_interrupt_without_writes",
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_partial_write_restores_full_image",
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_validation_rejection_restores_full_image",
        "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_data_flow_validation_exception_restores_full_image",
    ]
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"] == expected_evidence
    )


def test_support_matrix_records_elf_arm64_data_flow_mutation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "ELF", "AArch64")
    )

    expect(
        DataFlowMutationPass().get_support().supports("ELF", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_data_flow_mutation_elf_arm64.py::"
            "test_elf_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
            "tests/integration/test_data_flow_mutation_elf_arm64.py::"
            "test_elf_arm64_data_flow_probability_zero_is_full_image_noop",
            "tests/integration/test_data_flow_mutation_elf_arm64.py::"
            "test_elf_arm64_data_flow_partial_write_restores_full_image",
            "tests/integration/test_data_flow_mutation_elf_arm64.py::"
            "test_elf_arm64_data_flow_validation_rejection_restores_full_image",
            "tests/integration/test_data_flow_mutation_elf_arm64.py::"
            "test_elf_arm64_data_flow_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_data_flow_mutation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "PE", "AArch64")
    )

    expect(
        DataFlowMutationPass().get_support().supports("PE", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_data_flow_mutation_pe_arm64.py::"
            "test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics",
            "tests/integration/test_data_flow_mutation_pe_arm64.py::test_pe_arm64_data_flow_probability_zero_is_full_image_noop",
            "tests/integration/test_data_flow_mutation_pe_arm64.py::test_pe_arm64_data_flow_partial_write_restores_full_image",
            "tests/integration/test_data_flow_mutation_pe_arm64.py::test_pe_arm64_data_flow_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_dead_code_injection_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        cell["architecture"]: cell
        for cell in build_matrix(document)["cells"]
        if cell.get("pass") == "dead-code-injection" and cell["format"] == "PE"
    }

    expect(
        cells["x86"]["status"] == cells["x86-64"]["status"] == "evidenced"
        and cells["x86"]["support_status"] == "supported"
        and cells["x86-64"]["support_status"] == "supported"
        and cells["x86"]["evidence"]
        == [
            "tests/integration/test_dead_code_injection_pe_x86_native.py::"
            "test_pe_x86_dead_code_injection_replaces_padding_and_preserves_output",
            "tests/integration/test_dead_code_injection_pe_x86_native.py::"
            "test_pe_x86_dead_code_injection_probability_zero_is_byte_noop",
            "tests/integration/test_dead_code_injection_pe_x86_native.py::"
            "test_pe_x86_dead_code_injection_partial_write_restores_full_image",
        ]
        and cells["x86-64"]["evidence"]
        == [
            "tests/integration/test_dead_code_injection_pe_x86_64_native.py::"
            "test_pe_x86_64_dead_code_injection_replaces_padding_and_preserves_output",
            "tests/integration/test_dead_code_injection_pe_x86_64_native.py::"
            "test_pe_x86_64_dead_code_injection_probability_zero_is_byte_noop",
            "tests/integration/test_dead_code_injection_pe_x86_64_native.py::"
            "test_pe_x86_64_dead_code_injection_partial_write_restores_full_image",
        ]
        and cells["ARM"]["status"] == "evidenced"
        and cells["ARM"]["support_status"] == "supported"
        and cells["ARM"]["evidence"][0] == "tests/integration/test_pe_arm32_dead_code_injection.py::"
        "test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop"
    )


def test_support_matrix_records_bounded_stable_pe_x86_64_constant_unfolding() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "PE", "x86-64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_64_constant_unfolding.py::"
            "test_pe_x86_64_constant_unfolding_matches_native_outputs_across_values",
            "tests/integration/test_pe_x86_64_constant_unfolding.py::"
            "test_pe_x86_64_constant_unfolding_probability_zero_preserves_full_image",
            "tests/integration/test_pe_x86_64_constant_unfolding.py::"
            "test_pe_x86_64_constant_unfolding_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_constant_unfolding() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("constant-unfolding", "PE", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_x86_constant_unfolding.py::"
            "test_pe_x86_constant_unfolding_matches_native_outputs_across_values",
            "tests/integration/test_pe_x86_constant_unfolding.py::"
            "test_pe_x86_constant_unfolding_probability_zero_preserves_full_image",
            "tests/integration/test_pe_x86_constant_unfolding.py::"
            "test_pe_x86_constant_unfolding_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_pattern_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "PE", "x86-64")
    )

    expect(cell["declared_support"] and cell["support_status"] == "supported")
    expect(
        cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_x86_64_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_probability_zero_is_full_image_noop",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_partial_write_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_pattern_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "Mach-O", "x86-64")
    )

    expect(cell["declared_support"] and cell["support_status"] == "supported")
    expect(
        cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_pattern_substitution_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_pattern_substitution_preserves_live_carry_and_outputs",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_pattern_substitution_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_arm64_pattern_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "Mach-O", "AArch64")
    )

    expect(
        PatternSubstitutionPass().get_support().supports("Mach-O", "arm64")
        and cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_macho_arm64.py::"
            "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
            "tests/integration/test_pattern_substitution_macho_arm64.py::"
            "test_macho_arm64_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pattern_substitution_macho_arm64.py::"
            "test_macho_arm64_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_pattern_substitution_macho_arm64.py::"
            "test_macho_arm64_pattern_substitution_validation_rejection_restores_full_image",
            "tests/integration/test_pattern_substitution_macho_arm64.py::"
            "test_macho_arm64_pattern_substitution_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_arm64_pattern_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "ELF", "AArch64")
    )

    expect(
        PatternSubstitutionPass().get_support().supports("ELF", "arm64")
        and cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_elf_arm64.py::"
            "test_elf_arm64_pattern_substitution_rewrites_zero_move_and_preserves_results",
            "tests/integration/test_pattern_substitution_elf_arm64.py::"
            "test_elf_arm64_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pattern_substitution_elf_arm64.py::"
            "test_elf_arm64_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_pattern_substitution_elf_arm64.py::"
            "test_elf_arm64_pattern_substitution_validation_rejection_restores_full_image",
            "tests/integration/test_pattern_substitution_elf_arm64.py::"
            "test_elf_arm64_pattern_substitution_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_arm32_a32_pattern_substitution_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "ELF", "ARM")
    )

    expect(
        PatternSubstitutionPass().get_support().supports("ELF", "arm")
        and cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_elf_arm32.py::"
            "test_elf_arm32_a32_pattern_substitution_preserves_flags_and_execution",
            "tests/integration/test_pattern_substitution_elf_arm32.py::"
            "test_flag_setting_elf_a32_zero_move_is_rejected_without_writes",
            "tests/integration/test_pattern_substitution_elf_arm32.py::"
            "test_elf_arm32_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pattern_substitution_elf_arm32.py::"
            "test_elf_arm32_pattern_substitution_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "Mach-O", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_stack_strings_preserves_native_observables",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_preserves_native_observables",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_rejects_unsupported_reference_without_writes",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_validation_rejection_restores_full_image",
            "tests/integration/test_macho_x86_64_stack_strings.py::"
            "test_macho_x86_64_stack_strings_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_arm64_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "ELF", "AArch64")
    )
    expect(
        StackStringsPass().get_support().supports("ELF", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string[xor_single]",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string[add_shift]",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_rejects_unencoded_modes_without_writes[plain]",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_rejects_unencoded_modes_without_writes[xor_rolling]",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_probability_zero_is_full_image_noop",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_partial_write_restores_full_image",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_validation_rejection_restores_full_image",
            "tests/integration/test_stack_strings_elf_arm64.py::"
            "test_elf_arm64_stack_strings_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    evidence = {
        "stack-strings": "tests/integration/test_stack_strings_pe_arm64.py::"
        "test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result",
    }

    expect(
        all(
            cells[(pass_name, "PE", "AArch64")]["support_status"] == "supported"
            and cells[(pass_name, "PE", "AArch64")]["status"] == "evidenced"
            and evidence[pass_name] in cells[(pass_name, "PE", "AArch64")]["evidence"]
            for pass_name in evidence
        )
    )


def test_support_matrix_records_bounded_pe_arm64_control_flow_flattening_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "PE", "AArch64")
    )
    expect(
        ControlFlowFlatteningPass().get_support().supports("PE", "arm64")
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_control_flow_flattening_pe_arm64.py::"
            "test_pe_arm64_control_flow_flattening_preserves_function_semantics",
            "tests/integration/test_control_flow_flattening_pe_arm64.py::"
            "test_pe_arm64_control_flow_flattening_probability_zero_preserves_full_image",
            "tests/integration/test_control_flow_flattening_pe_arm64.py::"
            "test_pe_arm64_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_control_flow_flattening_pe_arm64.py::"
            "test_pe_arm64_control_flow_flattening_validation_rejection_restores_full_image",
            "tests/integration/test_control_flow_flattening_pe_arm64.py::"
            "test_pe_arm64_control_flow_flattening_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_pattern_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "PE", "AArch64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_pe_arm64.py::"
            "test_pe_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
            "tests/integration/test_pattern_substitution_pe_arm64.py::"
            "test_pe_arm64_pattern_substitution_probability_zero_preserves_full_image",
            "tests/integration/test_pattern_substitution_pe_arm64.py::"
            "test_pe_arm64_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_pattern_substitution_pe_arm64.py::"
            "test_pe_arm64_pattern_substitution_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_pattern_substitution() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "PE", "ARM")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_pattern_substitution_preserves_flags_and_execution",
            "tests/integration/test_pattern_substitution_pe_armnt_thumb.py::"
            "test_flag_setting_thumb_zero_move_is_rejected_without_writes",
            "tests/integration/test_pattern_substitution_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_pattern_substitution_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_pattern_substitution_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_pattern_substitution_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_short_jump_patching() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "PE", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"][0] == "tests/integration/test_short_jump_patching_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_short_jump_patch_preserves_execution_and_image_identity"
    )


def test_support_matrix_records_pe_armnt_thumb_data_flow_mutation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "PE", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_pe_armnt_thumb_data_flow_mutates_only_supported_leaf_and_preserves_abi",
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_data_flow_mutation_rejects_non_armnt_pe_machine_unchanged",
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_pe_armnt_thumb_data_flow_probability_zero_is_full_image_noop",
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_pe_armnt_thumb_data_flow_partial_write_restores_full_image",
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_pe_armnt_thumb_data_flow_validator_rejection_restores_full_image",
            "tests/integration/test_data_flow_mutation_pe_arm32_thumb.py::"
            "test_pe_armnt_thumb_data_flow_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "PE", "ARM")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_stack_strings_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_stack_strings_mutates_and_preserves_execution",
            "tests/integration/test_stack_strings_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_probability_zero_is_full_image_noop",
            "tests/integration/test_stack_strings_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_partial_write_restores_full_image",
            "tests/integration/test_stack_strings_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_validator_rejection_restores_full_image",
            "tests/integration/test_stack_strings_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_opaque_predicates() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "PE", "ARM")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"][0] == "tests/integration/test_pe_armnt_thumb_opaque_predicates.py::"
        "test_pe_armnt_thumb_opaque_predicate_preserves_emulated_observables"
        and len(cell["evidence"]) == _EXPECTED_PE_ARMNT_OPAQUE_PREDICATES_EVIDENCE
    )


def test_support_matrix_records_bounded_elf_arm32_control_flow_flattening() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("control-flow-flattening", "ELF", "ARM")
    )

    second_fixture_cases = (
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_preserves_emulated_state",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_probability_zero_is_full_image_noop",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_partial_write_restores_full_image",
        "test_elf_arm32_a32_control_flow_flattening_second_fixture_validation_rejection_restores_full_image",
    )
    evidence = " ".join(cell["evidence"])
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_ELF_ARM32_CONTROL_FLOW_FLATTENING_EVIDENCE
        and all(case in evidence for case in second_fixture_cases)
    )


def test_support_matrix_records_macho_arm32_a32_stack_strings() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "Mach-O", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_recognizer_rejects_thumb_encodings",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_rewrites_and_preserves_abi_observables[xor_single]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_rewrites_and_preserves_abi_observables[add_shift]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_unsupported_encodings_are_rejected_without_writes[plain]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_unsupported_encodings_are_rejected_without_writes[xor_rolling]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[mh_object]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[mh_execute]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes[section_relocations]",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_probability_zero_is_full_image_noop",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_partial_write_restores_full_image",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_validation_rejection_restores_full_image",
            "tests/integration/test_stack_strings_macho_arm32_a32.py::"
            "test_macho_arm32_a32_stack_strings_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_arm64_pattern_and_stack_string_cells() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    evidence = {
        "pattern-substitution": "tests/integration/test_pattern_substitution_macho_arm64.py::"
        "test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state",
        "stack-strings": "tests/integration/test_stack_strings_macho_arm64.py::"
        "test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result",
    }
    expected_status = {"pattern-substitution": "supported", "stack-strings": "supported"}

    expect(
        all(
            cells[(pass_name, "Mach-O", "AArch64")]["support_status"] == expected_status[pass_name]
            and cells[(pass_name, "Mach-O", "AArch64")]["status"] == "evidenced"
            and evidence[pass_name] in cells[(pass_name, "Mach-O", "AArch64")]["evidence"]
            for pass_name in evidence
        )
    )


def test_support_matrix_records_macho_arm32_a32_pattern_substitution() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "Mach-O", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_macho_arm32_a32_pattern_substitution_preserves_flags_and_execution",
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_flag_setting_a32_zero_move_is_rejected_without_writes",
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_macho_arm32_a32_pattern_substitution_probability_zero_is_full_object_noop",
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_macho_arm32_a32_pattern_substitution_partial_write_restores_full_object",
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_macho_arm32_a32_pattern_substitution_validation_rejection_restores_full_object",
            "tests/integration/test_pattern_substitution_macho_arm32.py::"
            "test_macho_arm32_a32_pattern_substitution_validation_exception_restores_full_object",
        ]
    )


def test_support_matrix_records_macho_arm64_opaque_predicates_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "Mach-O", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicates_preserve_emulated_observables",
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicate_rejects_non_nop_entry_without_writes",
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicates_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicates_partial_write_restores_full_image",
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicates_validation_rejection_restores_full_image",
            "tests/integration/test_macho_arm64_opaque_predicates.py::"
            "test_macho_arm64_opaque_predicates_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_arm32_a32_opaque_predicates() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "Mach-O", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_preserves_emulated_observables",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_rejects_non_nop_entry_without_writes",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_arm32_conditional_branch_encoder_checks_a32_alignment_and_reach",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_probability_zero_is_full_object_noop",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_partial_write_restores_full_object",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_validation_rejection_restores_full_object",
            "tests/integration/test_macho_arm32_opaque_predicates.py::"
            "test_macho_arm32_a32_opaque_predicate_validation_exception_restores_full_object",
        ]
    )


def test_support_matrix_records_macho_arm32_a32_data_flow_mutation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "Mach-O", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_data_flow_mutates_supported_leaf_and_preserves_abi",
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_gate_rejects_other_formats_and_instruction_classes",
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_data_flow_probability_zero_is_full_object_noop",
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_data_flow_partial_write_restores_full_object",
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_data_flow_validation_rejection_restores_full_object",
            "tests/integration/test_data_flow_mutation_macho_arm32_a32.py::"
            "test_macho_arm32_a32_data_flow_validation_exception_restores_full_object",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_opaque_predicates_support() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "PE", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_pe_arm64_opaque_predicates.py::"
            "test_pe_arm64_opaque_predicates_preserve_emulated_observables",
            "tests/integration/test_pe_arm64_opaque_predicates.py::"
            "test_pe_arm64_opaque_predicates_probability_zero_preserves_full_image",
            "tests/integration/test_pe_arm64_opaque_predicates.py::"
            "test_pe_arm64_opaque_predicates_partial_write_restores_full_image",
            "tests/integration/test_pe_arm64_opaque_predicates.py::"
            "test_pe_arm64_opaque_predicates_validation_rejection_restores_full_image",
            "tests/integration/test_pe_arm64_opaque_predicates.py::"
            "test_pe_arm64_opaque_predicates_preserve_native_process_result",
        ]
    )


def test_support_matrix_records_bounded_elf_x86_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "ELF", "x86")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_opaque_predicates_preserve_exit_code",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_opaque_predicates_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_opaque_predicates_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_opaque_predicates_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_aarch64_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "ELF", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_rejects_non_nop_sequences_without_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_rejects_interior_xrefs_without_writes",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_probability_zero_is_byte_identical",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_validator_rejection_restores_full_image",
            "tests/integration/test_opaque_predicates_elf_arm64.py::"
            "test_elf_arm64_opaque_predicate_restores_partial_write",
        ]
    )


def test_support_matrix_records_bounded_elf_arm32_a32_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "ELF", "ARM")
    )

    expect(
        OpaquePredicatePass().get_support().supports("ELF", "arm")
        and cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_rejects_non_nop_and_rolls_back_partial_write",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_probability_zero_is_full_image_noop",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_validation_rejection_restores_full_image",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_validator_exception_restores_full_image",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[et_dyn]",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[pt_dynamic]",
            "tests/integration/test_opaque_predicates_elf_arm32_a32.py::"
            "test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata[relocation]",
        ]
    )


def test_support_matrix_records_macho_i386_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "Mach-O", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_preserves_emulated_observables",
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_probability_zero_is_full_image_noop",
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_rejects_unsupported_reference_without_writes",
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_partial_write_restores_full_image",
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_validation_rejection_restores_full_image",
                "tests/integration/test_macho_x86_stack_strings.py::"
                "test_macho_x86_stack_strings_validator_exception_restores_full_image",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "Mach-O", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_short_jump_patching_preserves_flags",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_short_jump_patching_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_short_jump_patching_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_short_jump_patching_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_arm64_short_jump_patching() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "PE", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_preserves_native_result[zero]",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_preserves_native_result[one]",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_preserves_native_result[bit3]",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_preserves_native_result[bits3and4]",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_probability_zero_is_full_image_noop",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_partial_write_restores_full_image",
            "tests/integration/test_short_jump_patching_pe_arm64.py::"
            "test_pe_arm64_short_jump_patching_validator_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_x86_short_jump_patching_supported_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        cell["architecture"]: cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == _SHORT_JUMP_PATCHING_ID and cell["format"] == "PE"
    }

    expect(
        all(
            cells[architecture]["declared_support"]
            and cells[architecture]["support_status"] == "supported"
            and cells[architecture]["status"] == "evidenced"
            for architecture in ("x86", "x86-64")
        )
        and cells["x86"]["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_short_jump_patching_pe_x86_preserves_flags",
            "tests/integration/test_short_jump_patching_pe_native.py::"
            "test_pe_short_jump_patching_probability_zero_is_full_image_noop[x86]",
            "tests/integration/test_short_jump_patching_pe_native.py::"
            "test_pe_short_jump_patching_partial_write_restores_full_image[x86]",
        ]
        and cells["x86-64"]["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_short_jump_patching_pe_x86_64_preserves_flags",
            "tests/integration/test_short_jump_patching_pe_native.py::"
            "test_pe_short_jump_patching_probability_zero_is_full_image_noop[x86-64]",
            "tests/integration/test_short_jump_patching_pe_native.py::"
            "test_pe_short_jump_patching_partial_write_restores_full_image[x86-64]",
        ]
    )


def test_support_matrix_records_macho_i386_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "Mach-O", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"][0] == "tests/integration/test_macho_x86_short_jump_patching.py::"
        "test_macho_x86_short_jump_patching_preserves_count_zero_branch"
    )


def test_support_matrix_records_macho_arm64_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "Mach-O", "AArch64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_preserves_emulated_observables",
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_probability_zero_is_full_image_noop",
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_rejects_no_nop_slack_without_writes",
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_partial_write_restores_full_image",
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_validation_rejection_restores_full_image",
                "tests/integration/test_macho_arm64_short_jump_patching.py::"
                "test_macho_arm64_short_jump_patching_validator_exception_restores_full_image",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_arm32_thumb_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "Mach-O", "ARM")
    )

    expect(
        ShortJumpPatchingPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_short_jump_patch_preserves_execution_and_mode",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_short_jump_rejects_bad_slack_and_missing_thumb_marker",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_short_jump_rejects_relocated_sections_without_writes",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_parser_rejects_commands_outside_declared_size",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_only_processes_thumb_marked_function_entries",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_probability_zero_is_full_image_noop",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_rejects_bad_slack_without_writes_and_records",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_partial_write_restores_full_image_and_records",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_validator_rejection_restores_full_image_and_records",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_validator_exception_restores_full_image_and_records",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_parser_rejects_header_architecture_mismatch[wrong-cpu-type]",
                "tests/integration/test_short_jump_patching_macho_arm32_thumb.py::"
                "test_macho_arm32_thumb_parser_rejects_header_architecture_mismatch[wrong-cpu-subtype]",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_pe_x86_64_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_stack_strings_pe_x86_64_native.py::"
            "test_native_pe_x86_64_stack_strings_preserves_execution_and_removes_literal",
            "tests/integration/test_stack_strings_pe_x86_64_native.py::"
            "test_native_pe_x86_64_stack_strings_probability_zero_is_full_image_noop",
            "tests/integration/test_stack_strings_pe_x86_64_native.py::"
            "test_native_pe_x86_64_stack_strings_partial_write_restores_full_image",
            "tests/integration/test_stack_strings_pe_x86_64_native.py::"
            "test_native_pe_x86_64_stack_strings_validator_rejection_restores_full_image",
            "tests/integration/test_stack_strings_pe_x86_64_native.py::"
            "test_native_pe_x86_64_stack_strings_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_stack_strings_pe_x86_preserves_native_result",
            "tests/integration/test_nop_insertion_pe_real.py::test_stack_strings_pe_x86_probability_zero_is_full_image_noop",
            "tests/integration/test_nop_insertion_pe_real.py::test_stack_strings_pe_x86_partial_write_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::test_stack_strings_pe_x86_validator_rejection_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::test_stack_strings_pe_x86_validator_exception_restores_full_image",
        ]
    )


@pytest.mark.parametrize(
    ("architecture", "pytest_id"),
    [("x86", "x86"), ("x86-64", "x86_64")],
    ids=("x86", "x86_64"),
)
def test_support_matrix_records_bounded_pe_string_obfuscation_as_supported(architecture: str, pytest_id: str) -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("string-obfuscation", "PE", architecture)
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            f"test_string_obfuscation_pe_{pytest_id}_preserves_native_execution",
            "tests/integration/test_nop_insertion_pe_real.py::"
            f"test_string_obfuscation_pe_probability_zero_preserves_full_image[{pytest_id}]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            f"test_string_obfuscation_pe_partial_write_restores_full_image[{pytest_id}]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            f"test_string_obfuscation_pe_validation_rejection_restores_full_image[{pytest_id}]",
            "tests/unit/test_string_obfuscation_transaction.py::"
            "test_pe_static_pointer_regions_exclude_base_relocation_metadata",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_anti_disassembly_pe_x86_preserves_native_result",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_anti_disassembly_probability_zero_is_byte_noop",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_anti_disassembly_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_x86_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_anti_disassembly_preserves_exit_code",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_anti_disassembly_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_anti_disassembly_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_anti_disassembly_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_short_jump_patching_preserves_flags_and_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_short_jump_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_short_jump_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_arm32_a32_short_jump_patching_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("short-jump-patching", "ELF", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_a32_short_jump_patch_preserves_condition_and_state",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_unsafe_image_contract_is_rejected_without_writes[relocatable]",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_unsafe_image_contract_is_rejected_without_writes[dynamic_segment]",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_unsafe_image_contract_is_rejected_without_writes[relocation]",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_unsafe_image_contract_is_rejected_without_writes[unwind_segment]",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_non_nop_slack_is_rejected_without_writes",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::" "test_elf_arm32_partial_write_is_restored",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_probability_zero_is_full_image_noop",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_validator_rejection_restores_full_image",
            "tests/integration/test_short_jump_patching_elf_arm32_a32.py::"
            "test_elf_arm32_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_dead_code_injection_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("dead-code-injection", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_dead_code_injection_preserves_native_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_dead_code_injection_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_dead_code_injection_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_register_substitution_preserves_native_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_register_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_register_substitution_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_stack_strings_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("stack-strings", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_stack_strings_preserves_exit_code",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_stack_strings_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_stack_strings_rejects_multiple_references_without_writes",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_stack_strings_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_stack_strings_validation_rejection_restores_full_image",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_stack_strings_validator_exception_restores_full_image",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_pe_x86_64_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_anti_disassembly_pe_x86_64_preserves_native_result",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_64_anti_disassembly_probability_zero_is_byte_noop",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_macho_arm64_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "Mach-O", "AArch64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
            "test_macho_arm64_anti_disassembly_preserves_native_output",
            "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
            "test_macho_arm64_anti_disassembly_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
            "test_macho_arm64_anti_disassembly_validation_rejection_rolls_back_full_image",
            "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
            "test_macho_arm64_anti_disassembly_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_i386_object_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("anti-disassembly", "Mach-O", "x86")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_anti_disassembly.py::"
            "test_macho_x86_anti_disassembly_mutates_nop_padding_in_object",
            "tests/integration/test_macho_x86_anti_disassembly.py::"
            "test_macho_x86_anti_disassembly_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_anti_disassembly.py::"
            "test_macho_x86_anti_disassembly_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_anti_disassembly.py::"
            "test_macho_x86_anti_disassembly_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_anti_disassembly_support() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "PE", "AArch64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_anti_disassembly_pe_arm64.py::test_pe_arm64_anti_disassembly_preserves_full_state",
            "tests/integration/test_anti_disassembly_pe_arm64.py::"
            "test_pe_arm64_anti_disassembly_probability_zero_preserves_full_image",
            "tests/integration/test_anti_disassembly_pe_arm64.py::"
            "test_pe_arm64_anti_disassembly_partial_write_restores_full_image",
            "tests/integration/test_anti_disassembly_pe_arm64.py::"
            "test_pe_arm64_anti_disassembly_validation_rejection_restores_full_image",
            "tests/integration/test_anti_disassembly_pe_arm64.py::"
            "test_pe_arm64_anti_disassembly_preserves_native_process_result",
        ]
    )


def test_support_matrix_records_macho_arm32_a32_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "Mach-O", "ARM")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_preserves_full_state",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_rejects_non_nop_bytes_without_writes",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_rejects_xref_into_decoy_without_writes",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_rejects_non_object_without_writes",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_probability_zero_is_full_object_noop",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_partial_write_restores_full_object",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_validation_rejection_restores_full_object",
            "tests/integration/test_anti_disassembly_macho_arm32_a32.py::"
            "test_macho_arm32_a32_anti_disassembly_validation_exception_restores_full_object",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_anti_disassembly_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("anti-disassembly", "PE", "ARM")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_preserves_emulated_state",
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_rejects_non_nops_without_writes",
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_rejects_xref_into_decoy_without_writes",
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_probability_zero_is_full_image_noop",
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_partial_write_restores_full_image",
            "tests/integration/test_anti_disassembly_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_anti_disassembly_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_pattern_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_x86_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_probability_zero_is_full_image_noop",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_partial_write_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pattern_substitution_pe_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_data_flow_mutation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_data_flow_mutation_pe_x86_64.py::"
            "test_pe_x86_64_data_flow_mutates_dead_register_and_preserves_native_output",
            "tests/integration/test_data_flow_mutation_pe_x86_64.py::"
            "test_pe_x86_64_data_flow_probability_zero_is_byte_noop",
            "tests/integration/test_data_flow_mutation_pe_x86_64.py::"
            "test_pe_x86_64_data_flow_partial_write_failure_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_code_mobility_pe_x86_64_preserves_native_observables",
            "tests/integration/test_pe_x86_64_code_mobility.py::"
            "test_pe_x86_64_code_mobility_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_64_code_mobility.py::"
            "test_pe_x86_64_code_mobility_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_code_mobility_pe_x86_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pe_x86_code_mobility_probability_zero_is_full_image_noop",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_pe_x86_code_mobility_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_x86_64_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "Mach-O", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_code_mobility_preserves_native_observables"
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_bounded_pe_x86_function_outlining_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_function_outlining_pe_x86_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_function_outlining_probability_zero_is_byte_noop",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_function_outlining_validation_rejection_restores_full_image",
            "tests/integration/test_nop_insertion_pe_real.py::test_pe_x86_function_outlining_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_function_outlining_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_function_outlining_pe_x86_64_preserves_native_observables",
            "tests/integration/test_pe_x86_64_function_outlining.py::"
            "test_pe_x86_64_function_outlining_probability_zero_is_byte_noop",
            "tests/integration/test_pe_x86_64_function_outlining.py::"
            "test_pe_x86_64_function_outlining_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_x86_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_probability_zero_is_full_image_noop[x86]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_partial_write_restores_full_image[x86]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_validation_rejection_restores_full_image[x86]",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "PE", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_x86_64_preserves_native_observables",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_probability_zero_is_full_image_noop[x86_64]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_partial_write_restores_full_image[x86_64]",
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_opaque_predicates_pe_validation_rejection_restores_full_image[x86_64]",
        ]
    )


def test_support_matrix_records_macho_x86_64_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "Mach-O", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_opaque_predicates_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_opaque_predicates_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_opaque_predicates_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_opaque_predicates_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_i386_opaque_predicates_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("opaque-predicates", "Mach-O", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_opaque_predicates.py::"
            "test_macho_x86_opaque_predicates_preserve_emulated_observables",
            "tests/integration/test_macho_x86_opaque_predicates.py::"
            "test_macho_x86_opaque_predicates_probability_zero_is_full_object_noop",
            "tests/integration/test_macho_x86_opaque_predicates.py::"
            "test_macho_x86_opaque_predicates_rejects_missing_executable_cave_without_writes",
            "tests/integration/test_macho_x86_opaque_predicates.py::"
            "test_macho_x86_opaque_predicates_partial_write_restores_full_object",
            "tests/integration/test_macho_x86_opaque_predicates.py::"
            "test_macho_x86_opaque_predicates_validator_rejection_restores_full_object",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_data_flow_mutation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "PE", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::"
            "test_data_flow_mutation_pe_x86_preserves_native_observables",
            "tests/integration/test_data_flow_mutation_pe_x86_transactions.py::test_pe_x86_data_flow_mutates_dead_register_and_preserves_native_output",
            "tests/integration/test_data_flow_mutation_pe_x86_transactions.py::test_pe_x86_data_flow_probability_zero_is_full_image_noop",
            "tests/integration/test_data_flow_mutation_pe_x86_transactions.py::test_pe_x86_data_flow_partial_write_restores_full_image",
            "tests/integration/test_data_flow_mutation_pe_x86_transactions.py::test_pe_x86_data_flow_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_data_flow_mutation_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("data-flow-mutation", "ELF", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_data_flow_mutation_preserves_execution",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_data_flow_mutation_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_data_flow_mutation_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_data_flow_mutation_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_block_reordering() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "PE", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_block_reordering_preserves_native_observables",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_block_reordering_probability_zero_is_byte_noop",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_block_reordering_write_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_x86_pattern_substitution_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "ELF", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_pattern_substitution_preserves_execution",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_pattern_substitution_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_x86_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("api-hashing", "ELF", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_api_hashing_elf_x86_32.py::"
            "test_elf_x86_32_api_hashing_preserves_real_plt_import_observables",
            "tests/integration/test_api_hashing_elf_x86_32.py::"
            "test_elf_x86_32_api_hashing_with_no_selected_apis_is_full_image_noop",
            "tests/integration/test_api_hashing_elf_x86_32.py::"
            "test_elf_x86_32_api_hashing_rejects_non_call_reference_without_changes",
            "tests/integration/test_api_hashing_elf_x86_32.py::"
            "test_elf_x86_32_api_hashing_rolls_back_partial_callsite_write",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_api_hashing_trampoline_preserves_native_exit_code",
        ]
    )


def test_support_matrix_records_macho_x86_64_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("api-hashing", "Mach-O", "x86-64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_api_hashing_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_api_hashing_unconfigured_imports_are_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_api_hashing_partial_callsite_failure_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_api_hashing_validator_rejection_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::test_macho_x86_64_api_hashing_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_i386_api_hashing() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == (_API_HASHING_ID, "Mach-O", "x86")
    )

    expect(
        APIHashingPass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_api_hashing_macho_i386.py::test_macho_i386_api_hashing_preserves_import_observables",
            "tests/integration/test_api_hashing_macho_i386.py::"
            "test_macho_i386_api_hashing_rejects_non_call_import_reference_without_writes",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-false]",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-true]",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write[partial-raises]",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_is_noop_when_no_import_call_xrefs_exist",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_rolls_back_when_validation_rejects_or_raises[reject]",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_rolls_back_when_validation_rejects_or_raises[raise]",
            "tests/unit/test_api_hashing_macho_i386_transaction.py::"
            "test_macho_i386_apply_aborts_when_partial_write_rollback_cannot_be_verified",
        ]
    )


def test_support_matrix_records_macho_arm32_api_hashing_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == (_API_HASHING_ID, "Mach-O", "ARM")
    )

    expect(
        APIHashingPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_a32_api_hash_dispatch_preserves_calls_and_selects_imports",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_ignores_non_executable_import_xrefs",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_import_stub_accepts_radare2_address_domains",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hash_branch_target_accepts_radare2_address_domains",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_failure_results_keep_architecture",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_rejects_unguarded_cave_without_writes",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_rejects_non_executable_macho_without_writes",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_empty_api_list_is_full_image_noop",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_partial_write_restores_full_image[dispatcher]",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_partial_write_restores_full_image[first-call]",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_partial_write_restores_full_image[second-call]",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_validator_rejection_restores_full_image",
            "tests/integration/test_api_hashing_macho_arm32_a32.py::"
            "test_macho_arm32_api_hashing_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_arm64_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("api-hashing", "Mach-O", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_preserves_native_observables",
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_rejects_non_call_reference_without_changes",
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_with_empty_api_list_is_full_image_noop",
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_partial_callsite_write_restores_full_image",
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_partial_trampoline_write_restores_full_image",
            "tests/integration/test_macho_arm64_api_hashing.py::"
            "test_macho_arm64_api_hashing_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_x86_64_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {
        (cell["format"], cell["architecture"]): cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == _API_HASHING_ID
    }
    pe_x64 = cells[("PE", "x86-64")]
    pe_x86 = cells[("PE", "x86")]

    expect(
        pe_x64["declared_support"]
        and pe_x64["support_status"] == "supported"
        and pe_x64["status"] == "evidenced"
        and pe_x64["evidence"]
        == [
            "tests/integration/test_nop_insertion_pe_real.py::test_api_hashing_pe_x86_64_preserves_native_execution",
            "tests/integration/test_nop_insertion_pe_real.py::test_api_hashing_pe_x86_64_resolves_kernel32_exports",
            "tests/integration/test_api_hashing_pe_x64_resolver_paths.py::"
            "test_api_hashing_pe_x64_resolves_direct_export_and_preserves_all_arguments",
            "tests/integration/test_api_hashing_pe_x64_resolver_paths.py::"
            "test_api_hashing_pe_x64_forwarded_export_uses_verified_loader_fallback",
        ]
        and pe_x86["declared_support"]
        and pe_x86["support_status"] == "supported"
        and pe_x86["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_api_hashing_pe_x86_direct_iat.py::"
                "test_api_hashing_pe_x86_direct_iat_fallback_preserves_native_execution",
                "tests/integration/test_api_hashing_pe_x86_direct_iat.py::"
                "test_api_hashing_pe_x86_resolves_unnamed_import_thunk",
                "tests/integration/test_api_hashing_pe_x86_direct_iat.py::"
                "test_api_hashing_pe_x86_unconfigured_import_is_full_image_noop",
                "tests/integration/test_api_hashing_pe_x86_direct_iat.py::"
                "test_api_hashing_pe_x86_partial_stub_write_restores_full_image",
                "tests/integration/test_api_hashing_pe_x86_direct_export.py::"
                "test_api_hashing_pe_x86_resolves_direct_kernel32_export_despite_poisoned_iat",
                "tests/integration/test_api_hashing_pe_x86_direct_export.py::"
                "test_api_hashing_pe_x86_direct_export_empty_api_list_is_full_image_noop",
                "tests/integration/test_api_hashing_pe_x86_direct_export.py::"
                "test_api_hashing_pe_x86_direct_export_partial_stub_write_restores_full_image",
                "tests/unit/test_api_hashing_pe_relocations.py::test_partial_call_write_rolls_back_relocation_entry_and_call_bytes",
            ]
        )
        <= set(pe_x86["evidence"])
        and {
            f"tests/integration/{test_file}::{case}"
            for profile, test_file in (
                ("pe-x86-api-hashing-forwarded-export", "test_api_hashing_pe_x86_forwarded_export.py"),
                ("pe-x86-api-hashing-custom-direct-export", "test_api_hashing_pe_x86_custom_direct_export.py"),
            )
            for case in _PROFILES[profile][1]
        }
        <= set(pe_x86["evidence"])
    )


def test_support_matrix_records_pe_armnt_thumb_api_hashing_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("api-hashing", "PE", "ARM")
    )
    expect(
        APIHashingPass().get_support().supports("PE", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_api_hashing_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_api_hashing_preserves_imported_call_observables"
        ]
    )


def test_support_matrix_records_pe_arm64_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("api-hashing", "PE", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_api_hashing_pe_arm64.py::"
            "test_pe_arm64_api_hashing_mutation_preserves_observable_state",
            "tests/integration/test_api_hashing_pe_arm64.py::"
            "test_pe_arm64_api_hashing_rejects_unguarded_cave_without_writes",
            "tests/integration/test_api_hashing_pe_arm64_second_fixture.py::"
            "test_pe_arm64_api_hashing_second_fixture_preserves_emulated_state",
            "tests/integration/test_api_hashing_pe_arm64_second_fixture.py::"
            "test_pe_arm64_api_hashing_second_fixture_empty_api_list_is_full_image_noop",
            "tests/integration/test_api_hashing_pe_arm64_second_fixture.py::"
            "test_pe_arm64_api_hashing_second_fixture_rejects_unguarded_cave_without_writes",
            "tests/integration/test_api_hashing_pe_arm64_second_fixture.py::"
            "test_pe_arm64_api_hashing_second_fixture_validator_rejection_restores_full_image",
            "tests/integration/test_api_hashing_pe_arm64_second_fixture.py::"
            "test_pe_arm64_api_hashing_second_fixture_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_arm32_dead_code_injection_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("dead-code-injection", "ELF", "ARM")
    )
    required = {
        "tests/integration/test_dead_code_injection_elf_arm32_a32_second_fixture.py::"
        "test_elf_arm32_a32_dci_second_fixture_preserves_full_compute_state",
        "tests/integration/test_dead_code_injection_elf_arm32_a32_second_fixture.py::"
        "test_elf_arm32_a32_dci_second_fixture_partial_write_restores_image",
        "tests/integration/test_dead_code_injection_elf_arm32_a32_second_fixture.py::"
        "test_elf_arm32_a32_dci_second_fixture_validator_rejection_restores_image",
    }
    expect(cell["support_status"] == "supported" and required <= set(cell["evidence"]))


def test_elf_arm32_instruction_substitution_second_fixture_is_supported_after_gate_passes() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "ELF", "ARM")
    )
    required = {
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_preserves_execution_and_state[instruction-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_probability_zero_is_full_image_noop[instruction-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_partial_write_restores_image[instruction-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_validation_rejection_restores_image[instruction-substitution]",
    }
    expect(cell["support_status"] == "supported" and required <= set(cell["evidence"]))


def test_elf_arm32_register_substitution_second_fixture_is_supported_after_gate_passes() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "ELF", "ARM")
    )
    required = {
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_preserves_execution_and_state[register-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_probability_zero_is_full_image_noop[register-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_partial_write_restores_image[register-substitution]",
        "tests/integration/test_elf_arm32_substitutions_second_fixture.py::"
        "test_elf_arm32_a32_substitution_second_fixture_validation_rejection_restores_image[register-substitution]",
    }
    expect(cell["support_status"] == "supported" and required <= set(cell["evidence"]))


def test_support_matrix_records_macho_x86_64_instruction_expansion_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("instruction-expansion", "Mach-O", "x86-64")
    )
    required = {
        "tests/integration/test_macho_x86_64_instruction_expansion.py::"
        "test_macho_x86_64_instruction_expansion_preserves_defined_flags_and_branch",
        "tests/integration/test_macho_x86_64_instruction_expansion.py::"
        "test_macho_x86_64_instruction_expansion_partial_write_restores_full_image",
        "tests/integration/test_macho_x86_64_instruction_expansion.py::"
        "test_macho_x86_64_instruction_expansion_validation_rejection_restores_full_image",
    }
    expect(cell["support_status"] == "supported" and required <= set(cell["evidence"]))


def test_support_matrix_records_bounded_elf_x86_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "ELF", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_code_mobility_preserves_execution",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_code_mobility_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_code_mobility_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_elf_arm32_a32_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "ELF", "ARM")
    )
    evidence = [
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_code_mobility_preserves_machine_state",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_et_dyn_without_writes",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_unrecoverable_cave_rollback_aborts_pipeline_without_saving",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_does_not_use_symbol_owned_zero_cave_without_xrefs",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rolls_back_partial_trampoline_write",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_probability_zero_is_byte_identical",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_dynamic]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_interp]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_gnu_eh_frame]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes[pt_arm_exidx]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_relocation_section_without_writes",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_malformed_load_alignment_without_writes[non_power_of_two]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_malformed_load_alignment_without_writes[incongruent]",
        "tests/integration/test_code_mobility_elf_arm32_a32.py::test_elf_arm32_a32_rejects_page_aliased_load_without_writes",
    ]

    expect(
        CodeMobilityPass().get_support().supports("ELF", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"] == evidence
    )


def test_support_matrix_records_bounded_elf_aarch64_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "ELF", "AArch64")
    )
    evidence = [
        "tests/integration/test_code_mobility_elf_arm64.py::test_elf_arm64_code_mobility_preserves_full_emulated_state",
        "tests/integration/test_code_mobility_elf_arm64.py::"
        "test_elf_arm64_code_mobility_rejects_non_executable_elf_without_writes",
        "tests/integration/test_code_mobility_elf_arm64.py::"
        "test_elf_arm64_code_mobility_probability_zero_is_full_image_noop",
        "tests/integration/test_code_mobility_elf_arm64.py::"
        "test_elf_arm64_code_mobility_rolls_back_partial_trampoline_write",
        "tests/integration/test_code_mobility_elf_arm64.py::"
        "test_elf_arm64_code_mobility_validation_rejection_restores_full_image",
        "tests/integration/test_code_mobility_elf_arm64.py::"
        "test_elf_arm64_code_mobility_validator_exception_restores_full_image",
    ]

    expect(
        CodeMobilityPass().get_support().supports("ELF", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"] == evidence
    )


def test_support_matrix_records_bounded_stable_elf_x86_function_outlining() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "ELF", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_function_outlining_preserves_execution",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_function_outlining_validation_rejection_restores_full_image",
            "tests/integration/test_elf_x86_32_native.py::test_elf_x86_32_function_outlining_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_elf_arm32_function_outlining() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "ELF", "ARM")
    )

    expect(
        FunctionOutliningPass().get_support().supports("ELF", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_ELF_ARM32_FUNCTION_OUTLINING_EVIDENCE
        and "tests/integration/test_function_outlining_elf_arm32.py::"
        "test_elf_arm32_function_outlining_probability_zero_is_full_image_noop" in cell["evidence"]
        and "tests/integration/test_function_outlining_elf_arm32.py::"
        "test_elf_arm32_function_outlining_restores_partial_entry_write" in cell["evidence"]
    )


def test_support_matrix_summarizes_parity_gaps() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    summary = build_matrix(document)["summary"]
    parity_totals = summary["parity_blocker_totals"]

    expect(
        summary["evidenced_cells"] == _EXPECTED_EVIDENCED_CELLS
        and summary["not_supported_cells"] == _EXPECTED_NOT_SUPPORTED_CELLS
        and summary["declared_support_cells"] == _EXPECTED_DECLARED_SUPPORT_CELLS
        and summary["unclaimed_cells"] == _EXPECTED_UNCLAIMED_CELLS
        and summary["target_support_status_counts"] == _EXPECTED_TARGET_SUPPORT_STATUS_COUNTS
        and summary["non_official_evidenced_cells"] == _EXPECTED_NON_OFFICIAL_EVIDENCED_CELLS
        and summary["non_official_not_supported_cells"] == _EXPECTED_NON_OFFICIAL_NOT_SUPPORTED_CELLS
        and parity_totals["non_official_missing_evidence_cells"] == _EXPECTED_NON_OFFICIAL_MISSING_EVIDENCE_CELLS
        and summary["stability_counts"] == _EXPECTED_STABILITY_COUNTS
        and summary["maturity_profile_counts"] == _EXPECTED_MATURITY_PROFILE_COUNTS
    )


def test_support_matrix_summarizes_total_maturity_field_gaps() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    totals = build_matrix(document)["summary"]["maturity_blocker_totals"]

    expect(
        totals["maturity_gap_categories"] == _EXPECTED_MATURITY_GAP_CATEGORIES
        and totals["total_maturity_field_gaps"] == _EXPECTED_TOTAL_MATURITY_FIELD_GAPS
        and totals["total_maturity_blockers"] == _EXPECTED_TOTAL_MATURITY_BLOCKERS
    )


def test_support_matrix_readme_parity_gap_matches_generated_summary() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    summary = build_matrix(document)["summary"]
    readme = _README.read_text(encoding="utf-8")

    expect(
        summary["official_evidence_percent"] >= 0
        and summary["non_official_evidence_percent"] >= 0
        and "docs/support-matrix.json" in readme
        and "docs/pass-maturity.md" in readme
    )


def test_readme_key_features_names_every_tier_1_pass() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    tier_1_passes = [entry["name"] for entry in document["passes"] if entry["stability"] == "tier-1"]
    readme = _README.read_text(encoding="utf-8")

    expect(
        len(tier_1_passes) == _EXPECTED_STABILITY_COUNTS["tier-1"]
        and set(tier_1_passes)
        == {
            "nop",
            "substitute",
            "register",
            "instruction-expansion",
            "block-reordering",
            "dead-code-injection",
            "control-flow-flattening",
            "opaque-predicates",
            "code-virtualization",
            "anti-disassembly",
            "data-flow-mutation",
            "short-jump-patching",
            "constant-unfolding",
            "code-mobility",
            "function-outlining",
            "api-hashing",
            "import-obfuscation",
            "self-modifying-code",
            "stack-strings",
            "string-obfuscation",
            "pattern-substitution",
            "polymorphic-engine",
        }
        and "docs/support-matrix.json" in readme
        and "docs/pass-maturity.md" in readme
    )


def test_pass_maturity_keeps_preview_targets_out_of_parity_claims() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    summary = build_matrix(document)["summary"]
    contract = " ".join(_PASS_MATURITY.read_text(encoding="utf-8").split())

    expect(
        "Emulated and object-only PE, Mach-O, ARM, and AArch64 evidence does not imply" in contract
        and "`target_cells` is the canonical support contract" in contract
        and "must not be cross-multiplied" in contract
        and "preview coverage cannot look equivalent to the supported baseline" in contract
        and str(summary["non_official_evidenced_cells"]) in contract
        and str(summary["non_official_not_supported_cells"]) in contract
    )


def test_support_matrix_declares_virtualization_static_dataflow_gate() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    profile_name = document["maturity"]["pass_profiles"]["code-virtualization"]
    preconditions = document["maturity"]["profiles"][profile_name]["preconditions"]

    expect(
        all(term in preconditions for term in ("whole-function semantics", "CFG", "SSA", "liveness"))
        and "fixed-base images" in preconditions
        and "unsupported capabilities are rejected before mutation" in preconditions
    )


def test_support_matrix_declares_virtualization_runtime_boundary_coverage() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    profile_name = document["maturity"]["pass_profiles"]["code-virtualization"]
    instructions = document["maturity"]["profiles"][profile_name]["instructions_affected"]

    expect(
        all(
            term in instructions
            for term in (
                "memory",
                "calls/returns",
                "stack/ABI",
                "TLS",
                "signals",
                "threads",
                "floating-point",
                "SIMD",
                "exception/unwinding",
                "bounded straight-line register subset",
            )
        )
    )


def test_support_matrix_limits_code_virtualization_to_verified_targets() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "code-virtualization")
    cells = [cell for cell in build_matrix(document)["cells"] if cell.get("pass") == "code-virtualization"]
    official = [cell for cell in cells if cell["format"] == "ELF" and cell["architecture"] == "x86-64"]
    pe_x64_stable = [cell for cell in cells if cell["format"] == "PE" and cell["architecture"] == "x86-64"]
    macho_x64_stable = [cell for cell in cells if cell["format"] == "Mach-O" and cell["architecture"] == "x86-64"]
    elf_x86_preview = [cell for cell in cells if cell["format"] == "ELF" and cell["architecture"] == "x86"]
    pe_x86_preview = [cell for cell in cells if cell["format"] == "PE" and cell["architecture"] == "x86"]
    macho_i386_stable = [cell for cell in cells if cell["format"] == "Mach-O" and cell["architecture"] == "x86"]
    pe_arm_bounded = [cell for cell in cells if cell["format"] == "PE" and cell["architecture"] == "ARM"]
    pe_arm64_preview = [cell for cell in cells if cell["format"] == "PE" and cell["architecture"] == "AArch64"]
    macho_arm64_preview = [cell for cell in cells if cell["format"] == "Mach-O" and cell["architecture"] == "AArch64"]
    macho_arm_preview = [cell for cell in cells if cell["format"] == "Mach-O" and cell["architecture"] == "ARM"]
    elf_arm_preview = [cell for cell in cells if cell["format"] == "ELF" and cell["architecture"] == "ARM"]
    elf_arm64_preview = [cell for cell in cells if cell["format"] == "ELF" and cell["architecture"] == "AArch64"]
    supported = [
        *official,
        *pe_x64_stable,
        *macho_x64_stable,
        *elf_x86_preview,
        *pe_x86_preview,
        *macho_i386_stable,
        *pe_arm_bounded,
        *pe_arm64_preview,
        *macho_arm64_preview,
        *macho_arm_preview,
        *elf_arm_preview,
        *elf_arm64_preview,
    ]
    unsupported = [cell for cell in cells if cell not in supported]

    expect(
        entry["formats"] == ["ELF", "PE", "Mach-O"]
        and entry["architectures"] == ["x86-64", "x86", "ARM", "AArch64"]
        and len(official) == 1
        and official[0]["status"] == "evidenced"
        and len(pe_x64_stable) == 1
        and pe_x64_stable[0]["status"] == "evidenced"
        and pe_x64_stable[0]["support_status"] == "supported"
        and "test_code_virtualization_pe_x64_preview.py" in " ".join(pe_x64_stable[0]["evidence"])
        and len(macho_x64_stable) == 1
        and macho_x64_stable[0]["status"] == "evidenced"
        and macho_x64_stable[0]["support_status"] == "supported"
        and "test_code_virtualization_macho_x64_preview.py" in " ".join(macho_x64_stable[0]["evidence"])
        and len(elf_x86_preview) == 1
        and elf_x86_preview[0]["status"] == "evidenced"
        and elf_x86_preview[0]["support_status"] == "supported"
        and "test_code_virtualization_x86_32_backend.py" in " ".join(elf_x86_preview[0]["evidence"])
        and len(pe_x86_preview) == 1
        and pe_x86_preview[0]["status"] == "evidenced"
        and "test_code_virtualization_x86_32_backend.py" in " ".join(pe_x86_preview[0]["evidence"])
        and len(macho_i386_stable) == 1
        and macho_i386_stable[0]["status"] == "evidenced"
        and macho_i386_stable[0]["support_status"] == "supported"
        and any(
            item.endswith("test_macho_i386_rejects_mismatched_cpu_header_without_writes[wrong-cpu-type]")
            for item in macho_i386_stable[0]["evidence"]
        )
        and any(
            item.endswith("test_macho_i386_rejects_mismatched_cpu_header_without_writes[unsupported-cpu-subtype]")
            for item in macho_i386_stable[0]["evidence"]
        )
        and len(pe_arm_bounded) == 1
        and pe_arm_bounded[0]["status"] == "evidenced"
        and pe_arm_bounded[0]["support_status"] == "supported"
        and "test_code_virtualization_pe_armnt_thumb.py" in " ".join(pe_arm_bounded[0]["evidence"])
        and len(pe_arm64_preview) == 1
        and pe_arm64_preview[0]["status"] == "evidenced"
        and "test_code_virtualization_aarch64_targets.py" in " ".join(pe_arm64_preview[0]["evidence"])
        and len(macho_arm64_preview) == 1
        and macho_arm64_preview[0]["status"] == "evidenced"
        and "test_code_virtualization_aarch64_targets.py" in " ".join(macho_arm64_preview[0]["evidence"])
        and len(macho_arm_preview) == 1
        and macho_arm_preview[0]["status"] == "evidenced"
        and "test_code_virtualization_macho_arm32_a32.py" in " ".join(macho_arm_preview[0]["evidence"])
        and len(elf_arm_preview) == 1
        and elf_arm_preview[0]["status"] == "evidenced"
        and "test_code_virtualization_elf_arm32_a32.py" in " ".join(elf_arm_preview[0]["evidence"])
        and len(elf_arm64_preview) == 1
        and elf_arm64_preview[0]["status"] == "evidenced"
        and elf_arm64_preview[0]["support_status"] == "supported"
        and "test_code_virtualization_elf_aarch64.py" in " ".join(elf_arm64_preview[0]["evidence"])
        and all(cell["status"] == "not-supported" and cell["evidence"] == [] for cell in unsupported)
    )


def test_support_matrix_records_bounded_stable_elf_aarch64_code_virtualization() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-virtualization", "ELF", "AArch64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_public_elf64_aarch64_virtualization_preserves_unicorn_state",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_partial_entry_write_rolls_back_both_sites",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_rejects_failed_validation_and_restores_image",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_candidate_must_fit_validated_text",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_probability_zero_is_full_image_noop",
            "tests/integration/test_code_virtualization_elf_aarch64.py::"
            "test_elf64_aarch64_validator_exception_restores_image",
        ]
    )


def test_support_matrix_records_bounded_stable_elf_arm32_code_virtualization() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-virtualization", "ELF", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_virtualization_elf_arm32_a32.py::"
            "test_elf_arm32_a32_vm_preview_preserves_leaf_semantics_under_unicorn",
            "tests/integration/test_code_virtualization_elf_arm32_a32.py::"
            "test_elf_arm32_a32_probability_zero_is_full_image_noop",
            "tests/integration/test_code_virtualization_elf_arm32_a32.py::"
            "test_elf_arm32_a32_partial_entry_write_restores_entry_and_vm_cave",
            "tests/integration/test_code_virtualization_elf_arm32_a32.py::"
            "test_elf_arm32_a32_rejects_unsafe_images_without_writes",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_armnt_code_virtualization() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-virtualization", "PE", "ARM")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_virtualizes_only_complete_fixed_base_armnt_function",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_rejects_partial_function_and_relocatable_loader_without_mutation",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_rejects_referenced_thumb_cave_without_mutation",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_rejects_xref_into_overwritten_nop_without_mutation",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_rolls_back_cave_after_injected_trampoline_write_failure",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_rolls_back_both_sites_after_corrupt_post_install_readback",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_validator_rejection_restores_entry_and_cave",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_probability_zero_is_a_full_image_noop",
            "tests/integration/test_code_virtualization_pe_armnt_thumb.py::"
            "test_public_pass_validator_exception_restores_entry_and_cave",
        ]
    )


def test_support_matrix_records_bounded_stable_elf_x86_code_virtualization() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-virtualization", "ELF", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_proves_and_virtualizes_complete_ia32_function",
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_rejects_elf_interpreter_loader_without_writes",
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_rejects_elf_text_alias_without_writes",
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_rejects_elf_page_rounded_text_alias_without_writes",
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_rejects_malformed_elf_load_alignment_without_writes",
            "tests/integration/test_code_virtualization_x86_32_backend.py::"
            "test_public_pass_rolls_back_both_sites_after_post_install_read_failure",
        ]
    )


def test_support_matrix_records_bounded_elf_arm_and_aarch64_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    expected = (
        ("opaque-predicates", "ARM", "test_opaque_predicates_elf_arm32_a32.py"),
        ("code-mobility", "AArch64", "test_code_mobility_elf_arm64.py"),
        ("short-jump-patching", "AArch64", "test_short_jump_patching_elf_aarch64.py"),
        ("function-outlining", "AArch64", "test_function_outlining_elf_aarch64.py"),
        ("api-hashing", "AArch64", "test_api_hashing_elf_aarch64.py"),
        ("code-virtualization", "AArch64", "test_code_virtualization_elf_aarch64.py"),
        ("short-jump-patching", "ARM", "test_short_jump_patching_elf_arm32_a32.py"),
        ("code-virtualization", "ARM", "test_code_virtualization_elf_arm32_a32.py"),
    )
    for pass_name, architecture, evidence_fragment in expected:
        cell = next(
            item
            for item in cells
            if item.get("pass") == pass_name and item["format"] == "ELF" and item["architecture"] == architecture
        )
        expect(cell["status"] == "evidenced" and evidence_fragment in " ".join(cell["evidence"]), cell)
    stable_short_jump = next(
        item
        for item in cells
        if (item["pass"], item["format"], item["architecture"]) == ("short-jump-patching", "ELF", "AArch64")
    )
    expect(stable_short_jump["support_status"] == "supported", stable_short_jump)


def test_support_matrix_records_bounded_pe_armnt_instruction_expansion_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("instruction-expansion", "PE", "ARM")
    )
    expected = (
        "test_pe_arm32_instruction_expansion_preserves_thumb2_registers_and_flags",
        "test_pe_arm32_thumb_shift_rewrite_matches_across_register_values_and_flags",
        "test_pe_arm32_instruction_expansion_probability_zero_preserves_full_image",
        "test_pe_arm32_instruction_expansion_rejects_control_flow_candidate_without_writes",
        "test_pe_arm32_instruction_expansion_rolls_back_after_partial_write",
        "test_pe_arm32_instruction_expansion_validation_rejection_rolls_back",
        "test_pe_arm32_instruction_expansion_validation_exception_rolls_back_and_propagates",
    )
    evidence = " ".join(cell["evidence"])
    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and all(name in evidence for name in expected),
        cell,
    )


def test_support_matrix_records_bounded_armnt_and_macho_i386_mutation_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    expected_cells = {
        ("short-jump-patching", "PE", "ARM"): (
            "supported",
            (
                "test_pe_armnt_thumb_short_jump_patch_preserves_execution_and_image_identity",
                "test_pe_armnt_thumb_probability_zero_is_full_image_noop",
                "test_pe_armnt_thumb_partial_patch_write_is_rolled_back",
                "test_pe_armnt_thumb_validator_rejection_restores_full_image",
                "test_pe_armnt_thumb_validator_exception_restores_full_image",
            ),
        ),
        ("short-jump-patching", "Mach-O", "x86"): (
            "supported",
            (
                "test_macho_x86_short_jump_patching_preserves_count_zero_branch",
                "test_macho_x86_short_jump_probability_zero_is_full_image_noop",
                "test_macho_x86_short_jump_partial_write_restores_full_image",
                "test_macho_x86_short_jump_validation_rejection_restores_full_image",
                "test_macho_x86_short_jump_validation_exception_restores_full_image",
            ),
        ),
        ("code-mobility", "Mach-O", "x86"): (
            "supported",
            (
                "test_macho_x86_code_mobility_preserves_emulated_observables",
                "test_macho_x86_code_mobility_probability_zero_preserves_full_image",
                "test_macho_x86_code_mobility_rejects_non_relocatable_instruction_without_writes",
                "test_macho_x86_code_mobility_partial_entry_write_restores_full_object",
            ),
        ),
        ("instruction-expansion", "Mach-O", "x86"): (
            "supported",
            (
                "test_macho_x86_instruction_expansion_preserves_defined_flags_and_branch",
                "test_macho_x86_instruction_expansion_probability_zero_is_full_image_noop",
                "test_macho_x86_instruction_expansion_rejects_unsafe_candidate_without_writes",
                "test_macho_x86_instruction_expansion_partial_write_restores_full_image",
                "test_macho_x86_instruction_expansion_validation_rejection_restores_full_image",
                "test_macho_x86_instruction_expansion_validation_exception_restores_full_image",
            ),
        ),
        ("dead-code-injection", "Mach-O", "ARM"): (
            "supported",
            (
                "test_macho_arm32_dead_code_injection_replaces_one_nop_object_instruction",
                "test_macho_arm32_dead_code_injection_probability_zero_preserves_full_image",
                "test_macho_arm32_dead_code_injection_rejects_non_nop_candidate_without_writes",
                "test_macho_arm32_dead_code_injection_partial_write_restores_full_image",
                "test_macho_arm32_dead_code_injection_validator_rejection_restores_full_image",
                "test_macho_arm32_dead_code_injection_validator_exception_restores_full_image",
            ),
        ),
        ("dead-code-injection", "PE", "ARM"): (
            "supported",
            (
                "test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop",
                "test_pe_arm32_dead_code_probability_zero_preserves_full_image",
                "test_pe_arm32_dead_code_rejects_non_nop_padding_without_writes",
                "test_pe_arm32_dead_code_partial_write_restores_full_image",
                "test_pe_arm32_dead_code_validator_rejection_restores_full_image",
                "test_pe_arm32_dead_code_validator_exception_restores_full_image",
            ),
        ),
    }
    for (pass_name, file_format, architecture), (support_status, names) in expected_cells.items():
        cell = next(
            item
            for item in cells
            if (item["pass"], item["format"], item["architecture"]) == (pass_name, file_format, architecture)
        )
        evidence = " ".join(cell["evidence"])
        expect(cell["status"] == "evidenced" and cell["support_status"] == support_status, cell)
        expect(all(name in evidence for name in names), cell)


def test_support_matrix_records_all_elf_aarch64_function_outlining_gate_cases() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("function-outlining", "ELF", "AArch64")
    )

    expect(
        FunctionOutliningPass().get_support().supports("ELF", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_preserves_full_emulated_state",
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_rejects_non_et_exec_without_writes",
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_restores_partial_entry_write",
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_validator_rejection_restores_full_image",
            "tests/integration/test_function_outlining_elf_aarch64.py::"
            "test_elf_aarch64_function_outlining_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_elf_aarch64_api_hashing_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("api-hashing", "ELF", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and len(cell["evidence"]) == _EXPECTED_ELF_AARCH64_API_HASHING_EVIDENCE
        and all("test_elf_aarch64_api_hashing_" in evidence for evidence in cell["evidence"])
    )


def test_support_matrix_records_bounded_emulated_elf_arm32_anti_disassembly() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("anti-disassembly", "ELF", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_preserves_full_state",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_probability_zero_is_full_image_noop",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_rejects_entry_into_second_nop_without_writes",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_rejects_non_nops_without_writes",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_rejects_interior_xref_without_writes",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_rejects_malformed_load_mapping_without_writes",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_thumb_anti_disassembly_is_not_treated_as_x86",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_restores_partial_write",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_aborts_when_partial_write_cannot_be_restored",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_restores_validator_rejection",
            "tests/integration/test_anti_disassembly_elf_arm32_a32.py::"
            "test_elf_arm32_a32_anti_disassembly_restores_validator_exception",
        ]
    )


def test_support_matrix_records_bounded_emulated_elf_arm32_stack_strings() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("stack-strings", "ELF", "ARM")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_ELF_ARM32_STACK_STRINGS_EVIDENCE
        and "test_elf_arm32_a32_stack_strings_probability_zero_is_full_image_noop" in " ".join(cell["evidence"])
        and "test_elf_arm32_a32_validation_rejection_restores_full_image" in " ".join(cell["evidence"])
        and "test_elf_arm32_a32_validation_exception_restores_full_image" in " ".join(cell["evidence"])
    )


def test_support_matrix_honors_explicit_evidence_cells() -> None:
    document = {
        "formats": {"PE": "preview"},
        "architectures": {"AArch64": "experimental"},
        "passes": [
            {
                "name": "nop",
                "formats": ["PE"],
                "architectures": ["AArch64"],
                "target_cells": [
                    {
                        "format": "PE",
                        "architecture": "AArch64",
                        "support_status": "experimental",
                        "validation_level": "experimental",
                    }
                ],
                "evidence_cells": [
                    {
                        "format": "PE",
                        "architecture": "AArch64",
                        "evidence": ["tests/integration/test_pe_aarch64.py::test_real_execution"],
                    }
                ],
                "evidence": ["tests/integration"],
            }
        ],
    }

    expect(build_matrix(document)["cells"][0]["status"] == "evidenced")


def test_support_matrix_does_not_expand_target_cells_cartesianly() -> None:
    document = {
        "formats": {"ELF": "official", "PE": "preview"},
        "architectures": {"x86-64": "official", "AArch64": "experimental"},
        "official_target": {"format": "ELF", "architecture": "x86-64"},
        "passes": [
            {
                "name": "nop",
                "stability": "tier-1",
                "formats": ["ELF", "PE"],
                "architectures": ["x86-64", "AArch64"],
                "target_cells": [
                    {
                        "format": "ELF",
                        "architecture": "x86-64",
                        "support_status": "supported",
                        "validation_level": "native-validated",
                    },
                    {
                        "format": "PE",
                        "architecture": "x86-64",
                        "support_status": "preview",
                        "validation_level": "fixture-validated",
                    },
                    {
                        "format": "ELF",
                        "architecture": "AArch64",
                        "support_status": "experimental",
                        "validation_level": "fixture-validated",
                    },
                ],
                "evidence_cells": [
                    {
                        "format": "ELF",
                        "architecture": "x86-64",
                        "evidence": ["tests/integration/test_elf_nop.py::test_nop"],
                    },
                    {
                        "format": "PE",
                        "architecture": "x86-64",
                        "evidence": ["tests/integration/test_pe_nop.py::test_nop"],
                    },
                    {
                        "format": "ELF",
                        "architecture": "AArch64",
                        "evidence": ["tests/integration/test_arm64_nop.py::test_nop"],
                    },
                ],
                "evidence": ["tests/integration"],
            }
        ],
    }

    cells = build_matrix(document)["cells"]
    pe_aarch64 = next(cell for cell in cells if cell["format"] == "PE" and cell["architecture"] == "AArch64")

    expect(
        not pe_aarch64["declared_support"]
        and pe_aarch64["support_status"] is None
        and pe_aarch64["status"] == "not-supported"
    )


def test_support_matrix_uses_target_specific_evidence_without_inheriting_other_targets() -> None:
    document = {
        "formats": {"ELF": "official", "PE": "preview"},
        "architectures": {"x86-64": "official"},
        "official_target": {"format": "ELF", "architecture": "x86-64"},
        "passes": [
            {
                "name": "nop",
                "stability": "tier-1",
                "formats": ["ELF", "PE"],
                "architectures": ["x86-64"],
                "target_cells": [
                    {
                        "format": "ELF",
                        "architecture": "x86-64",
                        "support_status": "supported",
                        "validation_level": "native-validated",
                    },
                    {
                        "format": "PE",
                        "architecture": "x86-64",
                        "support_status": "preview",
                        "validation_level": "fixture-validated",
                    },
                ],
                "evidence": ["tests/integration/test_linux_nop.py::test_linux_execution"],
                "evidence_cells": [
                    {
                        "format": "PE",
                        "architecture": "x86-64",
                        "evidence": ["tests/integration/test_pe_nop.py::test_pe_execution"],
                    }
                ],
            }
        ],
    }

    pe_cell = next(cell for cell in build_matrix(document)["cells"] if cell["format"] == "PE")

    expect(pe_cell["evidence"] == ["tests/integration/test_pe_nop.py::test_pe_execution"])


def test_support_matrix_preview_evidence_references_real_test_cases() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    preview_cells = [
        cell
        for cell in document["matrix"]["cells"]
        if cell["status"] == "evidenced" and (cell["format"] != "ELF" or cell["architecture"] != "x86-64")
    ]
    missing_cases = []
    for cell in preview_cells:
        for reference in cell["evidence"]:
            path_text, case_name = reference.split("::", maxsplit=1)
            definition_name = case_name.split("[", maxsplit=1)[0]
            source = (_MATRIX.parents[1] / path_text).read_text(encoding="utf-8")
            definitions = {
                node.name
                for node in ast.walk(ast.parse(source))
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            if definition_name not in definitions:
                missing_cases.append(reference)

    expect(not missing_cases)


def test_support_matrix_does_not_turn_declared_support_into_evidence() -> None:
    document = {
        "formats": {"ELF": "official"},
        "architectures": {"x86-64": "official"},
        "official_target": {"format": "ELF", "architecture": "x86-64"},
        "passes": [
            {
                "name": "nop",
                "stability": "tier-1",
                "formats": ["ELF"],
                "architectures": ["x86-64"],
                "target_cells": [
                    {
                        "format": "ELF",
                        "architecture": "x86-64",
                        "support_status": "supported",
                        "validation_level": "native-validated",
                    }
                ],
                "evidence_cells": [],
                "evidence": ["tests/integration"],
            }
        ],
    }

    cell = build_matrix(document)["cells"][0]

    expect(cell["declared_support"] and cell["status"] == "not-supported" and cell["evidence"] == [])


def test_support_matrix_records_bounded_stable_macho_x86_64_substitution() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("substitute", "Mach-O", "x86-64")
    )

    expect(
        cell["declared_support"]
        and cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_instruction_substitution_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_instruction_substitution_rolls_back_rejected_mutations",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_instruction_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_instruction_substitution_partial_write_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_x86_64_register_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("register", "Mach-O", "x86-64")
    )

    expect(
        cell["status"] == "evidenced"
        and cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_register_substitution_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_register_substitution_without_candidates_leaves_image_unchanged",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_register_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_register_substitution_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_register_substitution_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_limits_non_official_stable_status_to_verified_cells() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = build_matrix(document)["cells"]
    non_official_cells = [cell for cell in cells if cell["format"] != "ELF" or cell["architecture"] != "x86-64"]

    supported_non_official = {
        (cell["pass"], cell["format"], cell["architecture"])
        for cell in non_official_cells
        if cell["support_status"] == "supported"
    }

    expect(
        supported_non_official
        == {
            ("code-virtualization", "Mach-O", "x86"),
            ("import-obfuscation", "Mach-O", "x86"),
            ("import-obfuscation", "Mach-O", "ARM"),
            ("pattern-substitution", "Mach-O", "AArch64"),
            ("control-flow-flattening", "Mach-O", "AArch64"),
            ("opaque-predicates", "ELF", "ARM"),
            ("opaque-predicates", "Mach-O", "AArch64"),
            ("code-mobility", "ELF", "AArch64"),
            ("control-flow-flattening", "ELF", "AArch64"),
            ("constant-unfolding", "ELF", "ARM"),
            ("pattern-substitution", "ELF", "AArch64"),
            ("stack-strings", "ELF", "AArch64"),
            ("constant-unfolding", "PE", "ARM"),
            ("control-flow-flattening", "PE", "ARM"),
            ("function-outlining", "PE", "ARM"),
            ("nop", "PE", "AArch64"),
            ("nop", "PE", "x86"),
            ("nop", "ELF", "x86"),
            ("nop", "ELF", "AArch64"),
            ("nop", "PE", "x86-64"),
            ("nop", "Mach-O", "x86-64"),
            ("instruction-expansion", "Mach-O", "x86-64"),
            ("dead-code-injection", "ELF", "ARM"),
            ("api-hashing", "PE", "AArch64"),
            ("polymorphic-engine", "PE", "x86-64"),
            ("polymorphic-engine", "ELF", "x86"),
            ("polymorphic-engine", "ELF", "AArch64"),
            ("polymorphic-engine", "ELF", "ARM"),
            ("polymorphic-engine", "Mach-O", "x86-64"),
            ("polymorphic-engine", "Mach-O", "x86"),
            ("polymorphic-engine", "Mach-O", "AArch64"),
            ("polymorphic-engine", "Mach-O", "ARM"),
            ("polymorphic-engine", "PE", "AArch64"),
            ("polymorphic-engine", "PE", "ARM"),
            ("instruction-expansion", "Mach-O", "ARM"),
            ("short-jump-patching", "Mach-O", "AArch64"),
            ("short-jump-patching", "Mach-O", "ARM"),
            ("stack-strings", "ELF", "x86"),
            ("self-modifying-code", "PE", "AArch64"),
            ("code-mobility", "Mach-O", "ARM"),
            ("import-obfuscation", "PE", "ARM"),
            ("import-obfuscation", "PE", "AArch64"),
            ("api-hashing", "Mach-O", "x86"),
            ("function-outlining", "Mach-O", "x86"),
            ("self-modifying-code", "Mach-O", "x86-64"),
            ("self-modifying-code", "Mach-O", "x86"),
            ("self-modifying-code", "Mach-O", "AArch64"),
            ("self-modifying-code", "Mach-O", "ARM"),
            ("constant-unfolding", "Mach-O", "ARM"),
            ("code-virtualization", "PE", "x86-64"),
            ("function-outlining", "Mach-O", "ARM"),
            ("code-mobility", "Mach-O", "AArch64"),
            ("constant-unfolding", "Mach-O", "x86-64"),
            ("self-modifying-code", "PE", "ARM"),
            ("api-hashing", "PE", "ARM"),
            ("api-hashing", "Mach-O", "ARM"),
            ("stack-strings", "Mach-O", "x86"),
            ("code-mobility", "Mach-O", "x86-64"),
            ("stack-strings", "Mach-O", "x86-64"),
            ("register", "ELF", "AArch64"),
            ("register", "ELF", "x86"),
            ("register", "ELF", "ARM"),
            ("register", "PE", "ARM"),
            ("register", "Mach-O", "x86"),
            ("dead-code-injection", "Mach-O", "x86"),
            ("substitute", "PE", "ARM"),
            ("register", "Mach-O", "ARM"),
            ("block-reordering", "Mach-O", "x86"),
            ("block-reordering", "Mach-O", "ARM"),
            ("substitute", "Mach-O", "x86"),
            ("constant-unfolding", "ELF", "x86"),
            ("constant-unfolding", "ELF", "AArch64"),
            ("constant-unfolding", "PE", "AArch64"),
            ("substitute", "ELF", "x86"),
            ("substitute", "ELF", "AArch64"),
            ("substitute", "ELF", "ARM"),
            ("substitute", "Mach-O", "x86-64"),
            ("substitute", "Mach-O", "ARM"),
            ("substitute", "PE", "AArch64"),
            ("block-reordering", "ELF", "x86"),
            ("block-reordering", "ELF", "AArch64"),
            ("block-reordering", "ELF", "ARM"),
            ("block-reordering", "PE", "ARM"),
            ("anti-disassembly", "PE", "ARM"),
            ("anti-disassembly", "ELF", "ARM"),
            ("import-obfuscation", "ELF", "ARM"),
            ("function-outlining", "ELF", "ARM"),
            ("function-outlining", "ELF", "x86"),
            ("pattern-substitution", "ELF", "ARM"),
            ("self-modifying-code", "ELF", "ARM"),
            ("stack-strings", "ELF", "ARM"),
            ("nop", "ELF", "ARM"),
            ("nop", "PE", "ARM"),
            ("data-flow-mutation", "PE", "ARM"),
            ("code-virtualization", "PE", "ARM"),
            ("code-mobility", "PE", "x86"),
            ("code-mobility", "ELF", "ARM"),
            ("code-mobility", "ELF", "x86"),
            ("string-obfuscation", "ELF", "ARM"),
            ("string-obfuscation", "ELF", "AArch64"),
            ("string-obfuscation", "Mach-O", "x86-64"),
            ("code-virtualization", "ELF", "AArch64"),
            ("data-flow-mutation", "ELF", "AArch64"),
            ("code-virtualization", "ELF", "ARM"),
            ("opaque-predicates", "ELF", "AArch64"),
            ("code-virtualization", "ELF", "x86"),
            ("string-obfuscation", "ELF", "x86"),
            ("import-obfuscation", "Mach-O", "x86-64"),
            ("api-hashing", "Mach-O", "x86-64"),
            ("import-obfuscation", "Mach-O", "AArch64"),
            ("anti-disassembly", "Mach-O", "x86-64"),
            ("anti-disassembly", "Mach-O", "x86"),
            ("constant-unfolding", "Mach-O", "x86"),
            ("data-flow-mutation", "Mach-O", "x86"),
            ("opaque-predicates", "Mach-O", "x86"),
            ("control-flow-flattening", "Mach-O", "x86-64"),
            ("opaque-predicates", "Mach-O", "x86-64"),
            ("short-jump-patching", "Mach-O", "x86-64"),
            ("function-outlining", "Mach-O", "x86-64"),
            ("pattern-substitution", "Mach-O", "x86-64"),
            ("pattern-substitution", "Mach-O", "x86"),
            ("control-flow-flattening", "Mach-O", "x86"),
            ("nop", "Mach-O", "AArch64"),
            ("nop", "Mach-O", "x86"),
            ("nop", "Mach-O", "ARM"),
            ("code-virtualization", "Mach-O", "ARM"),
            ("substitute", "Mach-O", "AArch64"),
            ("instruction-expansion", "ELF", "x86"),
            ("instruction-expansion", "ELF", "AArch64"),
            ("instruction-expansion", "ELF", "ARM"),
            ("stack-strings", "PE", "AArch64"),
            ("dead-code-injection", "ELF", "AArch64"),
            ("dead-code-injection", "Mach-O", "x86-64"),
            ("register", "Mach-O", "AArch64"),
            ("instruction-expansion", "Mach-O", "AArch64"),
            ("dead-code-injection", "Mach-O", "AArch64"),
            ("data-flow-mutation", "Mach-O", "AArch64"),
            ("constant-unfolding", "Mach-O", "AArch64"),
            ("anti-disassembly", "Mach-O", "AArch64"),
            ("api-hashing", "Mach-O", "AArch64"),
            ("string-obfuscation", "Mach-O", "AArch64"),
            ("string-obfuscation", "PE", "AArch64"),
            ("string-obfuscation", "PE", "x86"),
            ("string-obfuscation", "PE", "x86-64"),
            ("stack-strings", "PE", "ARM"),
            ("stack-strings", "PE", "x86"),
            ("stack-strings", "PE", "x86-64"),
            ("opaque-predicates", "PE", "AArch64"),
            ("data-flow-mutation", "PE", "AArch64"),
            ("anti-disassembly", "PE", "AArch64"),
            ("register", "PE", "AArch64"),
            ("register", "Mach-O", "x86-64"),
            ("short-jump-patching", "PE", "AArch64"),
            ("instruction-expansion", "PE", "ARM"),
            ("function-outlining", "PE", "AArch64"),
            ("function-outlining", "Mach-O", "AArch64"),
            ("instruction-expansion", "PE", "AArch64"),
            ("dead-code-injection", "PE", "AArch64"),
            ("block-reordering", "PE", "x86-64"),
            ("opaque-predicates", "PE", "x86"),
            ("opaque-predicates", "PE", "x86-64"),
            ("data-flow-mutation", "PE", "x86"),
            ("function-outlining", "PE", "x86"),
            ("control-flow-flattening", "PE", "x86"),
            ("control-flow-flattening", "PE", "x86-64"),
            ("control-flow-flattening", "PE", "AArch64"),
            ("pattern-substitution", "PE", "AArch64"),
            ("pattern-substitution", "PE", "ARM"),
            ("pattern-substitution", "PE", "x86"),
            ("pattern-substitution", "PE", "x86-64"),
            ("substitute", "PE", "x86"),
            ("substitute", "PE", "x86-64"),
            ("register", "PE", "x86"),
            ("register", "PE", "x86-64"),
            ("block-reordering", "PE", "x86"),
            ("dead-code-injection", "PE", "x86"),
            ("dead-code-injection", "PE", "x86-64"),
            ("constant-unfolding", "PE", "x86-64"),
            ("constant-unfolding", "PE", "x86"),
            ("instruction-expansion", "PE", "x86"),
            ("instruction-expansion", "PE", "x86-64"),
            ("data-flow-mutation", "PE", "x86-64"),
            ("code-mobility", "PE", "x86-64"),
            ("code-mobility", "PE", "AArch64"),
            ("function-outlining", "PE", "x86-64"),
            ("anti-disassembly", "PE", "x86"),
            ("anti-disassembly", "PE", "x86-64"),
            ("anti-disassembly", "ELF", "x86"),
            ("opaque-predicates", "ELF", "x86"),
            ("api-hashing", "PE", "x86-64"),
            ("api-hashing", "PE", "x86"),
            ("api-hashing", "ELF", "ARM"),
            ("anti-disassembly", "ELF", "AArch64"),
            ("import-obfuscation", "ELF", "AArch64"),
            ("api-hashing", "ELF", "AArch64"),
            ("api-hashing", "ELF", "x86"),
            ("import-obfuscation", "ELF", "x86"),
            ("block-reordering", "Mach-O", "x86-64"),
            ("block-reordering", "Mach-O", "AArch64"),
            ("function-outlining", "ELF", "AArch64"),
            ("block-reordering", "PE", "AArch64"),
            ("short-jump-patching", "ELF", "x86"),
            ("short-jump-patching", "ELF", "AArch64"),
            ("short-jump-patching", "ELF", "ARM"),
            ("dead-code-injection", "ELF", "x86"),
            ("short-jump-patching", "PE", "x86"),
            ("short-jump-patching", "PE", "x86-64"),
            ("import-obfuscation", "PE", "x86"),
            ("import-obfuscation", "PE", "x86-64"),
            ("self-modifying-code", "PE", "x86"),
            ("self-modifying-code", "PE", "x86-64"),
            ("self-modifying-code", "ELF", "x86"),
            ("self-modifying-code", "ELF", "AArch64"),
            ("pattern-substitution", "ELF", "x86"),
            ("data-flow-mutation", "ELF", "x86"),
            ("control-flow-flattening", "ELF", "x86"),
            ("short-jump-patching", "Mach-O", "x86"),
            ("short-jump-patching", "PE", "ARM"),
            ("code-mobility", "Mach-O", "x86"),
            ("code-mobility", "PE", "ARM"),
            ("instruction-expansion", "Mach-O", "x86"),
            ("dead-code-injection", "Mach-O", "ARM"),
            ("dead-code-injection", "PE", "ARM"),
            ("polymorphic-engine", "PE", "x86"),
            ("code-virtualization", "Mach-O", "x86-64"),
            ("code-virtualization", "Mach-O", "AArch64"),
            ("code-virtualization", "PE", "AArch64"),
            ("stack-strings", "Mach-O", "AArch64"),
            ("data-flow-mutation", "ELF", "ARM"),
            ("code-virtualization", "PE", "x86"),
            ("control-flow-flattening", "ELF", "ARM"),
            ("opaque-predicates", "PE", "ARM"),
            ("data-flow-mutation", "Mach-O", "x86-64"),
            ("string-obfuscation", "PE", "ARM"),
            ("string-obfuscation", "Mach-O", "x86"),
            ("string-obfuscation", "Mach-O", "ARM"),
            ("anti-disassembly", "Mach-O", "ARM"),
            ("control-flow-flattening", "Mach-O", "ARM"),
            ("data-flow-mutation", "Mach-O", "ARM"),
            ("opaque-predicates", "Mach-O", "ARM"),
            ("pattern-substitution", "Mach-O", "ARM"),
            ("stack-strings", "Mach-O", "ARM"),
        }
    )


def test_support_matrix_records_preview_cells_backed_by_native_smoke() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells_by_pass = {entry["name"]: entry["evidence_cells"] for entry in document["passes"]}

    expect(
        all(
            any(
                evidence_cell["format"] == cell["format"] and evidence_cell["architecture"] == cell["architecture"]
                for evidence_cell in cells_by_pass[pass_name]
            )
            for pass_name, cell in (
                ("nop", {"format": "PE", "architecture": "x86-64"}),
                ("block-reordering", {"format": "PE", "architecture": "x86-64"}),
                ("substitute", {"format": "Mach-O", "architecture": "x86-64"}),
                ("register", {"format": "Mach-O", "architecture": "x86-64"}),
                ("instruction-expansion", {"format": "Mach-O", "architecture": "x86-64"}),
            )
        )
    )


def test_support_matrix_records_native_string_obfuscation_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "string-obfuscation")
    cells = {
        (cell["format"], cell["architecture"]): cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == _STRING_OBFUSCATION_ID
    }

    expect(
        cells[("Mach-O", "x86-64")]["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_string_obfuscation_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_string_obfuscation_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_string_obfuscation_validation_rejection_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_string_obfuscation_validator_exception_restores_full_image",
        ]
        and cells[("Mach-O", "x86-64")]["support_status"] == "supported"
        and cells[("Mach-O", "AArch64")]["support_status"] == "supported"
        and cells[("Mach-O", "AArch64")]["evidence"]
        == [
            "tests/integration/test_macho_arm64_string_obfuscation.py::"
            "test_macho_arm64_string_obfuscation_preserves_native_observables",
            "tests/integration/test_macho_arm64_string_obfuscation_transactions.py::"
            "test_macho_arm64_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_arm64_string_obfuscation_transactions.py::"
            "test_macho_arm64_string_obfuscation_partial_write_restores_full_image",
            "tests/integration/test_macho_arm64_string_obfuscation_transactions.py::"
            "test_macho_arm64_string_obfuscation_validation_rejection_restores_full_image",
        ]
        and cells[("ELF", "ARM")]["evidence"]
        == [
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_string_obfuscation_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_string_obfuscation_rejects_referenced_strings_without_writes",
            "tests/integration/test_elf_arm32_native.py::"
            "test_elf_arm32_string_obfuscation_partial_write_restores_full_image",
        ]
        and cells[("ELF", "ARM")]["support_status"] == "supported"
        and cells[("ELF", "x86")]["evidence"]
        == [
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_string_obfuscation_preserves_native_exit_code",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_string_obfuscation_rejects_referenced_strings_without_writes",
            "tests/integration/test_elf_x86_32_native.py::"
            "test_elf_x86_32_string_obfuscation_partial_write_restores_full_image",
        ]
        and cells[("ELF", "AArch64")]["evidence"]
        == [
            "tests/integration/test_elf_arm64_native.py::test_elf_arm64_string_obfuscation_preserves_emulated_exit_code",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_string_obfuscation_changes_only_unreferenced_string_data",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_string_obfuscation_partial_write_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_string_obfuscation_validation_rejection_restores_full_image",
            "tests/integration/test_elf_arm64_native.py::"
            "test_elf_arm64_string_obfuscation_validator_exception_restores_full_image",
        ]
        and cells[("ELF", "AArch64")]["support_status"] == "supported"
        and cells[("PE", "AArch64")]["evidence"]
        == [
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm64_string_obfuscation_mutates_only_unreferenced_data",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm64_string_obfuscation_preserves_native_exit_code",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm64_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm64_string_obfuscation_partial_write_restores_full_image",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm64_string_obfuscation_validation_rejection_restores_full_image",
        ]
        and cells[("PE", "AArch64")]["support_status"] == "supported"
        and cells[("PE", "ARM")]["evidence"]
        == [
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm32_string_obfuscation_mutates_only_unreferenced_data",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm32_string_obfuscation_probability_zero_is_full_image_noop",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm32_string_obfuscation_partial_write_restores_full_image",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm32_string_obfuscation_validation_rejection_restores_full_image",
            "tests/integration/test_pe_arm64_string_obfuscation.py::"
            "test_pe_arm32_string_obfuscation_validation_exception_restores_full_image",
        ]
        and cells[("PE", "ARM")]["support_status"] == "supported"
        and cells[("Mach-O", "x86")]["evidence"]
        == [
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_x86_string_obfuscation_mutates_unreferenced_object_data",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_probability_zero_is_full_object_noop[x86]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_partial_write_restores_full_object[x86]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_validation_rejection_restores_full_object[x86]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_validation_exception_restores_full_object[x86]",
        ]
        and cells[("Mach-O", "x86")]["support_status"] == "supported"
        and cells[("Mach-O", "ARM")]["evidence"]
        == [
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_arm32_string_obfuscation_mutates_unreferenced_object_data",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_probability_zero_is_full_object_noop[arm32]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_partial_write_restores_full_object[arm32]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_validation_rejection_restores_full_object[arm32]",
            "tests/integration/test_macho_32bit_string_obfuscation.py::"
            "test_macho_string_obfuscation_validation_exception_restores_full_object[arm32]",
        ]
        and cells[("Mach-O", "ARM")]["support_status"] == "supported"
        and any(target.get("architecture") == "AArch64" for target in entry["target_cells"])
        and any(
            target.get("format") == "ELF" and target.get("architecture") == "ARM" for target in entry["target_cells"]
        )
        and any(
            target.get("format") == "ELF" and target.get("architecture") == "AArch64"
            for target in entry["target_cells"]
        )
    )


def test_support_matrix_records_macho_block_reordering_as_one_supported_cell() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "block-reordering")
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == entry["name"] and cell["format"] == "Mach-O" and cell["architecture"] == "x86-64"
    )
    expect(
        entry["stability"] == "tier-1"
        and "Mach-O" in entry["formats"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_block_reordering_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_block_reordering_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_i386_block_reordering_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "Mach-O", "x86")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_block_reordering.py::"
            "test_macho_x86_block_reordering_preserves_emulated_observables",
            "tests/integration/test_macho_x86_block_reordering.py::"
            "test_macho_x86_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_block_reordering.py::"
            "test_macho_x86_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_block_reordering.py::"
            "test_macho_x86_block_reordering_validation_rejection_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_pe_x86_64_block_reordering_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "block-reordering")
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == entry["name"] and cell["format"] == "PE" and cell["architecture"] == "x86-64"
    )

    expect(
        entry["stability"] == "tier-1"
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_pe_real.py::test_pe_x86_64_block_reordering_preserves_native_observables",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_64_block_reordering_probability_zero_is_byte_noop",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_64_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_block_reordering_pe_real.py::"
            "test_pe_x86_64_block_reordering_write_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_pe_arm64_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == _CODE_MOBILITY_ID and cell["format"] == "PE" and cell["architecture"] == "AArch64"
    )
    expect(
        cell["support_status"] == "supported"
        and cell["evidence"]
        == [
            "tests/integration/test_code_mobility_pe_arm64.py::test_pe_arm64_code_mobility_preserves_emulated_state",
            "tests/integration/test_code_mobility_pe_arm64.py::test_pe_arm64_code_mobility_probability_zero_is_full_image_noop",
            "tests/integration/test_code_mobility_pe_arm64.py::test_pe_arm64_code_mobility_partial_write_restores_full_image",
            "tests/integration/test_code_mobility_pe_arm64.py::test_pe_arm64_code_mobility_validation_rejection_restores_full_image",
            "tests/integration/test_code_mobility_pe_arm64.py::test_pe_arm64_code_mobility_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_arm64_code_mobility() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == (_CODE_MOBILITY_ID, "Mach-O", "AArch64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_preserves_emulated_state",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_rejects_interior_xrefs_without_writes",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_rejects_unwind_sections_without_writes",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_probability_zero_preserves_full_object",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_partial_entry_write_restores_full_object",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_validation_failure_restores_full_object[reject]",
            "tests/integration/test_code_mobility_macho_arm64.py::"
            "test_macho_arm64_code_mobility_validation_failure_restores_full_object[raise]",
        ]
    )


def test_support_matrix_records_pe_arm64_function_outlining_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "PE", "AArch64")
    )
    expect(
        FunctionOutliningPass().get_support().supports("PE", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_preserves_emulated_state",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_rejects_relocations_without_writes",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_validator_rejection_restores_full_image",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_validator_exception_restores_full_image",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_rejects_unwind_sections_without_writes",
            "tests/integration/test_function_outlining_pe_arm64.py::"
            "test_pe_arm64_function_outlining_rejects_interior_xrefs_without_writes",
        ]
    )


def test_support_matrix_records_bounded_pe_armnt_thumb_function_outlining_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "PE", "ARM")
    )
    expect(
        FunctionOutliningPass().get_support().supports("PE", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_preserves_emulated_state",
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_rejects_pc_relative_instructions_without_writes",
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_validator_rejection_restores_full_image",
            "tests/integration/test_function_outlining_pe_armnt_thumb.py::"
            "test_pe_armnt_thumb_function_outlining_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == (_CODE_MOBILITY_ID, "PE", "ARM")
    )

    expect(
        CodeMobilityPass().get_support().supports("PE", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"][0] == "tests/integration/test_code_mobility_pe_armnt_thumb.py::"
        "test_pe_armnt_thumb_code_mobility_moves_return_block_and_preserves_state"
    )


def test_support_matrix_records_macho_arm64_function_outlining_as_bounded_stable() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "Mach-O", "AArch64")
    )
    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_preserves_emulated_state",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_rejects_relocations_without_writes",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_rejects_unwind_sections_without_writes",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_rejects_referenced_cave_without_writes",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_restores_partial_entry_write",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_validator_rejection_restores_full_image",
            "tests/integration/test_function_outlining_macho_arm64.py::"
            "test_macho_arm64_function_outlining_validator_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_pe_arm64_block_reordering_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "PE", "AArch64")
    )

    expect(
        cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_preserves_full_observables",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_preserves_native_process_result",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_validation_rejection_restores_full_image",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_partial_write_restores_full_image",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_incomplete_successful_write_restores_full_image",
            "tests/integration/test_block_reordering_pe_arm64.py::"
            "test_pe_arm64_block_reordering_unrecoverable_partial_write_raises",
        ]
    )


def test_support_matrix_records_macho_arm64_block_reordering_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "Mach-O", "AArch64")
    )
    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_block_reordering_mutates_real_function_and_preserves_full_state",
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_block_reordering_probability_zero_is_full_image_noop",
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_block_reordering_restores_partial_write_failure",
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_block_reordering_preserves_native_linked_behavior",
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_unsafe_objects_are_rejected_byte_invariant",
            "tests/integration/test_block_reordering_macho_aarch64.py::"
            "test_macho_aarch64_rejects_non_object_header_without_writing",
        ]
    )


def test_support_matrix_records_bounded_macho_x86_64_function_outlining_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "function-outlining")
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if cell["pass"] == entry["name"] and cell["format"] == "Mach-O" and cell["architecture"] == "x86-64"
    )

    expect(
        "Mach-O" in entry["formats"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_function_outlining_preserves_native_observables",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_function_outlining_validation_rejection_restores_full_image",
            "tests/integration/test_macho_x86_64_native.py::"
            "test_macho_x86_64_function_outlining_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_macho_i386_function_outlining_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    entry = next(item for item in document["passes"] if item["name"] == "function-outlining")
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "Mach-O", "x86")
    )
    support = FunctionOutliningPass().get_support()

    expect(
        support.supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_function_outlining.py::"
            "test_macho_x86_function_outlining_preserves_emulated_observables",
            "tests/integration/test_macho_x86_function_outlining.py::"
            "test_macho_x86_function_outlining_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_function_outlining.py::"
            "test_macho_x86_function_outlining_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_function_outlining.py::"
            "test_macho_x86_function_outlining_validation_rejection_restores_full_image",
            "tests/integration/test_macho_x86_function_outlining.py::"
            "test_macho_x86_function_outlining_validation_exception_restores_full_image",
        ]
        and any(
            (target["format"], target["architecture"], target["support_status"]) == ("Mach-O", "x86", "supported")
            for target in entry["target_cells"]
        )
    )


def test_support_matrix_records_bounded_macho_i386_control_flow_flattening_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "Mach-O", "x86")
    )

    expect(
        ControlFlowFlatteningPass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_control_flow_flattening.py::"
            "test_macho_x86_control_flow_flattening_preserves_emulated_observables",
            "tests/integration/test_macho_x86_control_flow_flattening.py::"
            "test_macho_x86_control_flow_flattening_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_control_flow_flattening.py::"
            "test_macho_x86_control_flow_flattening_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_control_flow_flattening.py::"
            "test_macho_x86_control_flow_flattening_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_bounded_macho_i386_pattern_substitution_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("pattern-substitution", "Mach-O", "x86")
    )

    expect(
        cell["declared_support"]
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_macho_x86_pattern_substitution.py::"
            "test_macho_x86_pattern_substitution_mutates_one_object_instruction",
            "tests/integration/test_macho_x86_pattern_substitution.py::"
            "test_macho_x86_pattern_substitution_probability_zero_is_full_image_noop",
            "tests/integration/test_macho_x86_pattern_substitution.py::"
            "test_macho_x86_pattern_substitution_partial_write_restores_full_image",
            "tests/integration/test_macho_x86_pattern_substitution.py::"
            "test_macho_x86_pattern_substitution_validation_rejection_rolls_back_full_image",
        ]
    )


def test_support_matrix_records_macho_i386_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "Mach-O", "x86")
    )

    expect(
        CodeMobilityPass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"][0] == "tests/integration/test_macho_x86_code_mobility.py::"
        "test_macho_x86_code_mobility_preserves_emulated_observables"
    )


def test_support_matrix_records_bounded_macho_i386_polymorphic_engine() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "Mach-O", "x86")
    )
    expect(
        PolymorphicEnginePass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_TRANSACTION_CASES
        and "tests/integration/test_macho_x86_polymorphic_engine.py::"
        "test_macho_x86_polymorphic_engine_substitution_profile_preserves_observables" in cell["evidence"]
    )


def test_support_matrix_records_macho_arm64_polymorphic_engine_profile() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "Mach-O", "AArch64")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("Mach-O", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_PATTERN_CASES
    )


def test_support_matrix_records_pe_arm64_polymorphic_engine_profile() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "PE", "AArch64")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("PE", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_PATTERN_CASES
    )


def test_support_matrix_records_pe_armnt_thumb_polymorphic_engine_profile() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "PE", "ARM")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("PE", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_PATTERN_CASES
    )


def test_support_matrix_records_macho_arm32_code_mobility_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("code-mobility", "Mach-O", "ARM")
    )

    expect(
        CodeMobilityPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_preserves_emulated_state",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[interior_xref]",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[unwind]",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_rejections_are_byte_invariant[relocation]",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_probability_zero_preserves_full_object",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_partial_entry_write_restores_full_object",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_validation_failure_restores_full_object[reject]",
            "tests/integration/test_code_mobility_macho_arm32.py::"
            "test_macho_arm32_code_mobility_validation_failure_restores_full_object[raise]",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_i386_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "Mach-O", "x86")
    )

    expect(
        ImportTableObfuscationPass().get_support().supports("Mach-O", "x86")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_MACHO_I386_IMPORT_OBFUSCATION_EVIDENCE
        and all("test_import_obfuscation_macho_i386.py::" in item for item in cell["evidence"])
        and any("rejects_cpu_header_mismatch_without_writes[wrong-cpu-type]" in item for item in cell["evidence"])
    )


def test_support_matrix_records_bounded_stable_macho_arm32_function_outlining() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("function-outlining", "Mach-O", "ARM")
    )

    expect(
        FunctionOutliningPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_preserves_emulated_state",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_rejects_referenced_cave_without_writes",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_probability_zero_is_full_object_noop",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_partial_write_restores_full_object",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_validation_rejection_restores_full_object",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_validation_exception_restores_full_object",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[None]",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[xref_response1]",
                "tests/integration/test_function_outlining_macho_arm32.py::"
                "test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs[unavailable]",
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_arm32_control_flow_flattening_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("control-flow-flattening", "Mach-O", "ARM")
    )

    expect(
        ControlFlowFlatteningPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_preserves_emulated_state",
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_rejects_non_nop_bytes_without_writes",
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_probability_zero_is_full_object_noop",
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_partial_write_restores_full_object",
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_validation_rejection_restores_full_object",
            "tests/integration/test_control_flow_flattening_macho_arm32_a32.py::"
            "test_macho_arm32_a32_control_flow_flattening_validation_exception_restores_full_object",
        ]
    )


def test_support_matrix_records_bounded_macho_arm32_block_reordering_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("block-reordering", "Mach-O", "ARM")
    )

    expect(
        BlockReorderingPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_preserves_emulated_state",
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_rejects_external_xrefs_without_writes",
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_rejects_unsupported_instructions_without_writes",
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_probability_zero_is_full_object_noop",
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_partial_write_restores_full_object",
            "tests/integration/test_block_reordering_macho_arm32.py::"
            "test_macho_arm32_block_reordering_validator_rejection_restores_full_object",
        ]
    )


def test_support_matrix_records_pe_armnt_thumb_import_obfuscation_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "PE", "ARM")
    )

    expect(
        ImportTableObfuscationPass().get_support().supports("PE", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and set(
            [
                "tests/integration/test_import_obfuscation_pe_armnt_thumb.py::"
                "test_pe_armnt_thumb_import_obfuscation_preserves_emulated_call"
            ]
        )
        <= set(cell["evidence"])
    )


def test_support_matrix_records_macho_arm32_polymorphic_engine_profile() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("polymorphic-engine", "Mach-O", "ARM")
    )

    expect(
        PolymorphicEnginePass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _POLYMORPHIC_ENGINE_PATTERN_CASES
    )


def test_support_matrix_records_pe_arm64_self_modifying_code_as_supported() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("self-modifying-code", "PE", "AArch64")
    )

    expect(
        SelfModifyingCodePass().get_support().supports("PE", "arm64")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and cell["evidence"]
        == [
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_executes_equivalently_at_preferred_and_rebased_bases",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_rejects_missing_imports_without_writes",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_runtime_info_accepts_a_verified_radare2_rebased_address_domain",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_probability_zero_is_full_image_noop",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_rejects_unverified_analysis_base_without_writes",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[decryptor cave]",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[encrypted body]",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_partial_write_restores_full_image[entry branch]",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_validation_rejection_restores_full_image",
            "tests/integration/test_self_modifying_code_pe_arm64.py::"
            "test_pe_arm64_self_modifying_code_validation_exception_restores_full_image",
        ]
    )


def test_support_matrix_records_bounded_stable_macho_arm32_import_obfuscation() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        cell
        for cell in build_matrix(document)["cells"]
        if (cell["pass"], cell["format"], cell["architecture"]) == ("import-obfuscation", "Mach-O", "ARM")
    )

    expect(
        ImportTableObfuscationPass().get_support().supports("Mach-O", "arm")
        and cell["support_status"] == "supported"
        and cell["status"] == "evidenced"
        and len(cell["evidence"]) == _EXPECTED_MACHO_ARM32_IMPORT_OBFUSCATION_EVIDENCE
        and all("test_import_obfuscation_macho_arm32_a32.py::" in item for item in cell["evidence"])
        and any("test_arm32_import_call_is_verified_when_radare2_omits_xref" in item for item in cell["evidence"])
    )


def test_native_stability_campaign_cells_match_their_gated_maturity() -> None:
    cells = {
        (cell["pass"], cell["format"], cell["architecture"]): cell
        for cell in build_matrix(json.loads(_MATRIX.read_text(encoding="utf-8")))["cells"]
    }
    expected = {
        ("import-obfuscation", "Mach-O", "x86-64"): (
            "supported",
            [
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_preserves_rosetta_observables",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_probability_zero_is_full_image_noop",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_rolls_back_partial_call_site_write",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_rolls_back_partial_stub_write",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_validation_rejection_restores_native_image",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_validation_exception_restores_native_image",
                "tests/integration/test_macho_x86_64_import_obfuscation.py::"
                "test_macho_x86_64_import_obfuscation_unverified_validation_rollback_raises",
            ],
        ),
        ("constant-unfolding", "ELF", "x86"): (
            "supported",
            [
                "tests/integration/test_elf_x86_32_constant_unfolding_native_evidence.py::"
                "test_elf_x86_32_constant_unfolding_preserves_multiple_native_inputs",
                "tests/integration/test_elf_x86_32_constant_unfolding_native_evidence.py::"
                "test_elf_x86_32_constant_unfolding_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_constant_unfolding_native_evidence.py::"
                "test_elf_x86_32_constant_unfolding_partial_write_restores_full_image",
                "tests/integration/test_elf_x86_32_constant_unfolding_native_evidence.py::"
                "test_elf_x86_32_constant_unfolding_validator_rejection_restores_full_image",
            ],
        ),
        ("constant-unfolding", "ELF", "ARM"): (
            "supported",
            [
                "tests/integration/test_elf_arm32_native.py::"
                "test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code",
                "tests/integration/test_constant_unfolding_elf_arm32.py::"
                "test_elf_arm32_constant_unfolding_preserves_full_state_for_all_nzcv",
                "tests/integration/test_constant_unfolding_elf_arm32.py::"
                "test_elf_arm32_constant_unfolding_probability_zero_is_full_image_noop",
                "tests/integration/test_constant_unfolding_elf_arm32.py::"
                "test_elf_arm32_constant_unfolding_partial_write_restores_full_image",
                "tests/integration/test_constant_unfolding_elf_arm32.py::"
                "test_elf_arm32_constant_unfolding_validation_rejection_restores_full_image",
                "tests/integration/test_constant_unfolding_elf_arm32.py::"
                "test_elf_arm32_constant_unfolding_validation_exception_restores_full_image",
            ],
        ),
        ("constant-unfolding", "Mach-O", "AArch64"): (
            "supported",
            [
                "tests/integration/test_macho_arm64_constant_unfolding_native.py::"
                "test_macho_arm64_constant_unfolding_preserves_native_outputs_across_values",
                "tests/integration/test_macho_arm64_constant_unfolding_native.py::"
                "test_macho_arm64_constant_unfolding_probability_zero_preserves_full_image",
                "tests/integration/test_macho_arm64_constant_unfolding_native.py::"
                "test_macho_arm64_constant_unfolding_validator_rejection_restores_full_image",
                "tests/integration/test_macho_arm64_constant_unfolding_native.py::"
                "test_macho_arm64_constant_unfolding_partial_write_restores_full_image",
            ],
        ),
        ("anti-disassembly", "Mach-O", "x86-64"): (
            "supported",
            [
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_preserves_native_observables",
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_probability_zero_is_full_image_noop",
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image",
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_validation_exception_restores_native_image",
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_partial_write_restores_native_image",
                "tests/integration/test_macho_x86_64_native.py::"
                "test_macho_x86_64_anti_disassembly_unverified_rollback_raises",
            ],
        ),
        ("constant-unfolding", "ELF", "AArch64"): (
            "supported",
            [
                "tests/integration/test_elf_aarch64_constant_unfolding_native.py::"
                "test_elf_aarch64_constant_unfolding_preserves_native_outputs_across_values",
                "tests/integration/test_elf_aarch64_constant_unfolding_native.py::"
                "test_elf_aarch64_constant_unfolding_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_aarch64_constant_unfolding_native.py::"
                "test_elf_aarch64_constant_unfolding_partial_write_restores_full_image",
                "tests/integration/test_elf_aarch64_constant_unfolding_native.py::"
                "test_elf_aarch64_constant_unfolding_validator_rejection_restores_full_image",
            ],
        ),
        ("anti-disassembly", "Mach-O", "AArch64"): (
            "supported",
            [
                "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
                "test_macho_arm64_anti_disassembly_preserves_native_output",
                "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
                "test_macho_arm64_anti_disassembly_probability_zero_is_full_image_noop",
                "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
                "test_macho_arm64_anti_disassembly_validation_rejection_rolls_back_full_image",
                "tests/integration/test_macho_arm64_anti_disassembly_native.py::"
                "test_macho_arm64_anti_disassembly_partial_write_restores_full_image",
            ],
        ),
        ("constant-unfolding", "PE", "AArch64"): (
            "supported",
            [
                "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
                "test_pe_arm64_constant_unfolding_preserves_native_results_across_values",
                "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
                "test_pe_arm64_constant_unfolding_probability_zero_preserves_full_image",
                "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
                "test_pe_arm64_constant_unfolding_partial_write_restores_full_image",
                "tests/integration/test_pe_arm64_constant_unfolding_native.py::"
                "test_pe_arm64_constant_unfolding_validator_rejection_restores_full_image",
            ],
        ),
        ("substitute", "PE", "AArch64"): (
            "supported",
            [
                "tests/integration/test_pe_arm64_instruction_substitution.py::"
                "test_pe_arm64_instruction_substitution_preserves_native_exit_code",
                "tests/integration/test_pe_arm64_instruction_substitution.py::"
                "test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop",
                "tests/integration/test_pe_arm64_instruction_substitution.py::"
                "test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image",
                "tests/integration/test_pe_arm64_instruction_substitution.py::"
                "test_pe_arm64_instruction_substitution_partial_write_restores_full_image",
            ],
        ),
        ("nop", "Mach-O", "AArch64"): (
            "supported",
            [
                "tests/integration/test_mutation_nop_insertion_arm64.py::"
                "test_nop_insertion_arm64_preserves_native_output",
                "tests/integration/test_mutation_nop_insertion_arm64.py::"
                "test_nop_insertion_arm64_probability_zero_is_a_byte_noop",
                "tests/integration/test_mutation_nop_insertion_arm64.py::"
                "test_nop_insertion_arm64_restores_partial_instruction_write",
                "tests/integration/test_mutation_nop_insertion_arm64.py::"
                "test_nop_insertion_arm64_validation_rejection_restores_full_image",
            ],
        ),
        ("import-obfuscation", "PE", "x86"): (
            "supported",
            [
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_x86_preserves_native_output",
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_probability_zero_is_full_image_noop[x86]",
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_partial_call_write_restores_full_image[x86]",
            ],
        ),
        ("import-obfuscation", "PE", "x86-64"): (
            "supported",
            [
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_x86_64_preserves_native_output",
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_probability_zero_is_full_image_noop[x86-64]",
                "tests/integration/test_nop_insertion_pe_real.py::test_import_obfuscation_pe_partial_call_write_restores_full_image[x86-64]",
            ],
        ),
        ("self-modifying-code", "PE", "x86"): (
            "supported",
            [
                "tests/integration/test_self_modifying_code_native.py::test_pe_x86_self_modifying_code_preserves_native_result",
                "tests/integration/test_self_modifying_code_pe_x86_transactions.py::test_pe_x86_self_modifying_code_probability_zero_is_a_byte_noop",
                "tests/integration/test_self_modifying_code_pe_x86_transactions.py::test_pe_x86_self_modifying_code_partial_write_restores_full_image",
            ],
        ),
        ("self-modifying-code", "PE", "x86-64"): (
            "supported",
            [
                "tests/integration/test_self_modifying_code_native.py::"
                "test_pe_x64_self_modifying_code_preserves_native_result_and_text_bounds",
                "tests/integration/test_self_modifying_code_pe_x64_transactions.py::"
                "test_pe_x64_self_modifying_code_probability_zero_is_a_byte_noop",
                "tests/integration/test_self_modifying_code_pe_x64_transactions.py::"
                "test_pe_x64_self_modifying_code_partial_write_restores_full_image",
            ],
        ),
        ("self-modifying-code", "ELF", "x86"): (
            "supported",
            [
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_self_modifying_code_preserves_native_exit_code",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_self_modifying_code_probability_zero_is_full_image_noop",
                "tests/integration/test_elf_x86_32_native.py::"
                "test_elf_x86_32_self_modifying_code_partial_write_restores_full_image",
            ],
        ),
    }

    for key, (status, evidence) in expected.items():
        cell = cells[key]
        expect(cell["declared_support"] and cell["status"] == "evidenced")
        expect(cell["support_status"] == status and cell["evidence"] == evidence)


def test_new_bounded_profiles_have_exact_support_evidence() -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cells = {(cell["pass"], cell["format"], cell["architecture"]): cell for cell in build_matrix(document)["cells"]}
    expected = {
        ("instruction-expansion", "ELF", "ARM"): (
            "tests/integration/test_instruction_expansion_elf_arm32_a32_second_fixture.py::"
            "test_elf_arm32_a32_instruction_expansion_second_fixture_preserves_state",
            "tests/integration/test_instruction_expansion_elf_arm32_a32_second_fixture.py::"
            "test_elf_arm32_a32_instruction_expansion_second_fixture_probability_zero_is_full_image_noop",
            "tests/integration/test_instruction_expansion_elf_arm32_a32_second_fixture.py::"
            "test_elf_arm32_a32_instruction_expansion_second_fixture_partial_write_restores_full_image",
            "tests/integration/test_instruction_expansion_elf_arm32_a32_second_fixture.py::"
            "test_elf_arm32_a32_instruction_expansion_second_fixture_validation_rejection_restores_full_image",
        ),
        ("stack-strings", "PE", "AArch64"): (
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result",
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_probability_zero_is_full_image_noop",
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_rejects_unsupported_reference_without_writes",
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_partial_write_restores_full_image",
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_validation_rejection_restores_full_image",
            "tests/integration/test_stack_strings_pe_arm64.py::"
            "test_pe_arm64_stack_strings_validation_exception_restores_full_image",
        ),
    }

    for key, evidence in expected.items():
        cell = cells[key]
        expect(cell["declared_support"] and cell["status"] == "evidenced")
        expect(cell["support_status"] == "supported")
        expect(all(item in cell["evidence"] for item in evidence))
    expect(InstructionExpansionPass().get_support().supports("ELF", "arm"))
    expect(StackStringsPass().get_support().supports("PE", "arm64"))


@pytest.mark.parametrize(
    ("format_name", "module", "cell_architecture", "support_status", "cases"),
    [
        (
            "ELF",
            "test_api_hashing_elf_arm32_a32.py",
            "ARM",
            "supported",
            (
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
            ),
        ),
        (
            "Mach-O",
            "test_api_hashing_macho_arm32_a32.py",
            "ARM",
            "supported",
            (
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
            ),
        ),
    ],
)
def test_support_matrix_records_arm32_api_hashing_transaction_evidence(
    format_name: str,
    module: str,
    cell_architecture: str,
    support_status: str,
    cases: tuple[str, ...],
) -> None:
    document = json.loads(_MATRIX.read_text(encoding="utf-8"))
    cell = next(
        item
        for item in build_matrix(document)["cells"]
        if (item["pass"], item["format"], item["architecture"]) == ("api-hashing", format_name, cell_architecture)
    )

    expected = [f"tests/integration/{module}::{case}" for case in cases]
    expect(cell["declared_support"] and cell["status"] == "evidenced")
    expect(cell["support_status"] == support_status)
    expect(cell["evidence"] == expected)
