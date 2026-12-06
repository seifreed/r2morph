"""Keep pass runtime support aligned with the published exact target cells."""

import json
from pathlib import Path
from typing import Any

import pytest

from r2morph.mutations.base import MutationPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_MATRIX_PATH = Path(__file__).resolve().parents[2] / "docs" / "support-matrix.json"
_PASSES: dict[str, type[MutationPass]] = {
    "dead-code-injection": DeadCodeInjectionPass,
    "short-jump-patching": ShortJumpPatchingPass,
    "substitute": InstructionSubstitutionPass,
    "nop": NopInsertionPass,
}
_DOC_TO_CODE_ARCH = {"x86-64": "x86_64", "x86": "x86", "AArch64": "arm64", "ARM": "arm"}


@pytest.mark.parametrize("pass_id", tuple(_PASSES))
def test_pass_support_cells_match_published_matrix(pass_id: str) -> None:
    document: dict[str, Any] = json.loads(_MATRIX_PATH.read_text(encoding="utf-8"))
    row = next(item for item in document["passes"] if item["name"] == pass_id)
    expected_cells = {(cell["format"], cell["architecture"]) for cell in row["target_cells"]}
    support = _PASSES[pass_id]().get_support()

    for binary_format in document["formats"]:
        for doc_architecture in document["architectures"]:
            cell = (binary_format, doc_architecture)
            code_architecture = _DOC_TO_CODE_ARCH[doc_architecture]
            expect(
                support.supports(binary_format, code_architecture) == (cell in expected_cells),
                f"{pass_id}: support mismatch for {cell}",
            )
