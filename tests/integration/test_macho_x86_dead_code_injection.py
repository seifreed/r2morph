"""Structural evidence for dead-code replacement in Mach-O i386 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_dead_code_injection.o"
_FIXTURE_SHA256 = "383bbabf2d95794efa293d0466d620a4ee9faccbaee480d1980cbeb71121860c"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_FUNCTION_SIZE = 20
_PADDING_OFFSET = 3
_ORIGINAL_PADDING = bytes.fromhex("9090")
_MUTATED_PADDING = bytes.fromhex("89f6")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


@pytest.mark.integration
def test_macho_x86_dead_code_injection_replaces_only_object_padding(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        function = next(function for function in binary.get_functions() if function["addr"] == text_address)
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 2,
                "code_complexity": "medium",
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    padding_offset = text_start + _PADDING_OFFSET
    expected_offsets = {
        padding_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_PADDING, _MUTATED_PADDING, strict=True))
        if before != after
    }
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_disassembly = reopened.r2.cmdj(f"pdj 1 @ {text['vaddr'] + _PADDING_OFFSET}")[0]["disasm"]
        mutated_padding = reopened.read_bytes(text["vaddr"] + _PADDING_OFFSET, len(_MUTATED_PADDING))
        code_after = reopened.read_bytes(text["vaddr"], text["size"])
    code_before = original[text_start : text_start + text["size"]]

    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "20-byte function with one two-byte padding run": function["size"] == _FUNCTION_SIZE
        and original[text_start + _PADDING_OFFSET : text_start + _PADDING_OFFSET + 2] == _ORIGINAL_PADDING,
        "one same-width dead-code replacement": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["injection_points_found"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == _ORIGINAL_PADDING.hex()
        and records[0]["mutated_bytes"] == _MUTATED_PADDING.hex(),
        "self-MOV preserves the selected register": mutated_padding == _MUTATED_PADDING
        and mutated_disassembly == "mov esi, esi",
        "only the padding bytes changed": changed_offsets == expected_offsets,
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
        {
            "checks": checks,
            "result": result,
            "records": records,
            "mutated_padding": mutated_padding.hex(),
            "mutated_disassembly": mutated_disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_offsets": sorted(expected_offsets),
        },
    )
