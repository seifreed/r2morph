"""Structural evidence for NOP insertion in 32-bit Mach-O objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_nop_insertion.o"
_FIXTURE_SHA256 = "46edae1dea7de3c3dfe5c6dd72de1110fe8dff94e5db6cd441ae213c6a0993d0"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


@pytest.mark.integration
def test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        text_before = original[text_start : text_start + text["size"]]
        architecture = _architecture(binary)
        # Mach-O object symbols are not exposed as functions by radare2's `aa`.
        # Declare the single fixture function explicitly for this object-only pass check.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        mutations = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    expect(
        hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256
        and architecture == _ARCHITECTURE
        and result["mutations_applied"] == 1
        and len(mutations) == 1
        and mutations[0]["mutation_kind"] == "nop_insertion"
        and text_address <= mutations[0]["start_address"] < text_address + text["size"]
        and text_after != text_before
        and len(mutated) == len(original)
        and mutated[:28] == original[:28]
        and reopened_architecture == _ARCHITECTURE,
        f"{result=}, {architecture=}, {reopened_architecture=}",
    )
