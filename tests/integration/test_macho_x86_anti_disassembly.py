"""Structural, object-only evidence for AntiDisassembly on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_anti_disassembly.o"
_FIXTURE_SHA256 = "b8020f78ebfb1a9c2298d4a00647abd42b720d46899bdcd481464891adfabc3f"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ORIGINAL_PADDING = bytes.fromhex("90909090")
_MUTATED_DECOY = bytes.fromhex("eb02e800")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


@pytest.mark.integration
def test_macho_x86_anti_disassembly_mutates_nop_padding_in_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 3, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    mutation_address = records[0]["start_address"] if len(records) == 1 else -1
    mutation_offset = text_start + mutation_address - text_address
    expected_offsets = set(range(mutation_offset, mutation_offset + len(_MUTATED_DECOY)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_decoy = reopened.read_bytes(mutation_address, len(_MUTATED_DECOY))
        code_after = reopened.read_bytes(text_address, text["size"])
    code_before = original[text_start : text_start + text["size"]]

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one anti-disassembly insertion": result["total_injections"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == _ORIGINAL_PADDING.hex()
        and records[0]["mutated_bytes"] == _MUTATED_DECOY.hex(),
        "NOP padding changed to expected decoy": original[mutation_offset : mutation_offset + 4] == _ORIGINAL_PADDING
        and mutated_decoy == _MUTATED_DECOY,
        "only the selected padding changed": changed_offsets == expected_offsets,
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated function observables preserved": all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(code_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
    }
    expect(
        all(checks.values()),
        {"checks": checks, "changed_offsets": sorted(changed_offsets), "expected_offsets": sorted(expected_offsets)},
    )
