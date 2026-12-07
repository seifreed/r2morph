"""Structural evidence for NOP insertion in 32-bit Mach-O objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_nop_insertion.o"
_FIXTURE_SHA256 = "b6452abdf552c924300dae24f439fc66eef95ac2b544a12a58cc74001028bc31"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


@pytest.mark.integration
def test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout(tmp_path: Path) -> None:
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
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        mutations = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    code_before = original[text_start : text_start + text["size"]]
    code_after = text_after
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    expect(
        hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256
        and architecture == _ARCHITECTURE
        and result["mutations_applied"] == 1
        and len(mutations) == 1
        and mutations[0]["mutation_kind"] == "nop_insertion"
        and mutations[0]["original_bytes"] == "89c0"
        and mutations[0]["mutated_bytes"] == "9090"
        and text_address <= mutations[0]["start_address"] < text_address + text["size"]
        and text_after != text_before
        and len(mutated) == len(original)
        and mutated[:28] == original[:28]
        and reopened_architecture == _ARCHITECTURE
        and all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(code_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
        f"{result=}, {architecture=}, {reopened_architecture=}",
    )
