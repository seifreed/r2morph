"""Keep pass runtime support aligned with the published exact target cells."""

import json
from pathlib import Path
from typing import Any

import pytest

from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationPass
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect

_MATRIX_PATH = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
_PASSES: dict[str, type[MutationPass]] = {
    "nop": NopInsertionPass,
    "substitute": InstructionSubstitutionPass,
    "register": RegisterSubstitutionPass,
    "instruction-expansion": InstructionExpansionPass,
    "block-reordering": BlockReorderingPass,
    "dead-code-injection": DeadCodeInjectionPass,
    "control-flow-flattening": ControlFlowFlatteningPass,
    "opaque-predicates": OpaquePredicatePass,
    "code-virtualization": CodeVirtualizationPass,
    "anti-disassembly": AntiDisassemblyPass,
    "data-flow-mutation": DataFlowMutationPass,
    "short-jump-patching": ShortJumpPatchingPass,
    "constant-unfolding": ConstantUnfoldingPass,
    "code-mobility": CodeMobilityPass,
    "function-outlining": FunctionOutliningPass,
    "api-hashing": APIHashingPass,
    "import-obfuscation": ImportTableObfuscationPass,
    "self-modifying-code": SelfModifyingCodePass,
    "stack-strings": StackStringsPass,
    "string-obfuscation": StringObfuscationPass,
    "pattern-substitution": PatternSubstitutionPass,
    "polymorphic-engine": PolymorphicEnginePass,
}
_DOC_ARCH_ALIASES = {
    "x86-64": {"x86_64", "x86-64", "amd64", "x64"},
    "x86": {"x86", "i386", "i686", "386"},
    "AArch64": {"aarch64", "arm64"},
    "ARM": {"arm", "arm32", "thumb"},
}
_DEFAULT_CODE_ARCH = {"x86-64": "x86_64", "x86": "x86", "AArch64": "arm64", "ARM": "arm"}


@pytest.mark.parametrize("pass_id", tuple(_PASSES))
def test_pass_support_cells_match_published_matrix(pass_id: str) -> None:
    document: dict[str, Any] = json.loads(_MATRIX_PATH.read_text(encoding="utf-8"))
    row = next(item for item in document["passes"] if item["name"] == pass_id)
    expected_cells = {(cell["format"], cell["architecture"]) for cell in row["target_cells"]}
    support = _PASSES[pass_id]().get_support()
    expect(support.stability == ("stable" if row["stability"] == "tier-1" else "experimental"))

    for binary_format in document["formats"]:
        for doc_architecture in document["architectures"]:
            cell = (binary_format, doc_architecture)
            code_architecture = next(
                (
                    architecture
                    for architecture in support.architectures
                    if architecture.lower() in _DOC_ARCH_ALIASES[doc_architecture]
                ),
                _DEFAULT_CODE_ARCH[doc_architecture],
            )
            expect(
                support.supports(binary_format, code_architecture) == (cell in expected_cells),
                f"{pass_id}: support mismatch for {cell}",
            )


def test_pass_support_contract_covers_every_matrix_row() -> None:
    document: dict[str, Any] = json.loads(_MATRIX_PATH.read_text(encoding="utf-8"))
    expect(set(_PASSES) == {row["name"] for row in document["passes"]})
