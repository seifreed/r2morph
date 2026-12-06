"""Object-only evidence for OpaquePredicates on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_opaque_predicates.o"
_FIXTURE_SHA256 = "ef41e789f64ef8d943617d9ee7b0602d7cf75f2398b8e1468603ed1eb1588c10"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are defined by the final ADD.
_SEED = 20261204
_CAVE_WINDOW_SIZE = 64
_NEAR_JUMP_OPCODE = 0xE9
_ZERO_PATH_RESULT = 207
_NONZERO_PATH_RESULT = 107


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, ecx: int) -> tuple[int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x2000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code) + 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, _INITIAL_EFLAGS)
    emulator.emu_start(_CODE_BASE, return_address, count=64)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_opaque_predicates_preserve_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover object-file functions consistently.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    expect(
        result["mutations_applied"] == 1 and result["functions_mutated"] == 1 and len(functions) == len(records) == 1,
        {"result": result, "functions": functions, "records": records},
    )
    record = records[0]
    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_architecture = _architecture(reopened)
        patched_bytes = reopened.read_bytes(record["start_address"], len(bytes.fromhex(record["mutated_bytes"])))
        cave_bytes = reopened.read_bytes(record["metadata"]["cave_address"], _CAVE_WINDOW_SIZE)

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    patch_offset = text_start + record["start_address"] - text_address
    patch_size = len(bytes.fromhex(record["mutated_bytes"]))
    cave_offset = text_start + record["metadata"]["cave_address"] - text_address
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    changed_cave_offsets = changed_offsets - set(range(patch_offset, patch_offset + patch_size))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic opaque predicate": record["metadata"]["predicate_type"] == "always_false",
        "trampoline and code-cave payload reopened": patched_bytes == bytes.fromhex(record["mutated_bytes"])
        and patched_bytes[0] == _NEAR_JUMP_OPCODE
        and cave_bytes.startswith(bytes.fromhex("31c985c97502eb0190"))
        and cave_bytes[9:14] == bytes.fromhex("b864000000")
        and cave_bytes[14] == _NEAR_JUMP_OPCODE,
        "only the relocated block and nearby executable cave changed": bool(changed_offsets)
        and changed_offsets
        <= set(range(patch_offset, patch_offset + patch_size))
        | set(range(cave_offset, cave_offset + _CAVE_WINDOW_SIZE))
        and bool(changed_cave_offsets),
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated branch, result, stack, and flags preserved": all(
            _execute_function(original_code, ecx) == _execute_function(mutated_code, ecx) for ecx in (0, 1, 0xFFFFFFFF)
        )
        and _execute_function(mutated_code, 0)[0] == _ZERO_PATH_RESULT
        and _execute_function(mutated_code, 1)[0] == _NONZERO_PATH_RESULT,
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "changed_offsets": sorted(changed_offsets),
            "cave_bytes": cave_bytes.hex(),
        },
    )
