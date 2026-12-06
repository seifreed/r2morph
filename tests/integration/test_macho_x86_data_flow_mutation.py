"""Object-only evidence for DataFlowMutation on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_data_flow_mutation.o"
_FIXTURE_SHA256 = "15ee23ce24f5cb33de76806811c2a5b1ccb42ad5914e799b5916655ad51c5e70"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_OFFSET = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are defined by the final ADD.
_SEED = 20261203


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, ecx: int) -> tuple[int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, _INITIAL_EFLAGS)
    emulator.emu_start(_CODE_BASE, return_address, count=32)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_data_flow_mutation_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # A nonzero entry is required because the pass intentionally skips address zero.
        entry_address = text_address + _ENTRY_OFFSET
        binary.r2.cmd(f"af @ {entry_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        reopened_bytes = reopened.read_bytes(entry_address, 5)

    original_code = original[text_start + _ENTRY_OFFSET : text_start + text["size"]]
    mutated_code = mutated[text_start + _ENTRY_OFFSET : text_start + text["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic dead-register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["liveness_analysis_used"] == 1
        and result["use_liveness"] is True
        and len(functions) == 1
        and len(records) == 1
        and records[0]["metadata"]["original_register"] == "ecx"
        and records[0]["metadata"]["substitute_register"] == "eax",
        "same-size code mutation preserves object layout": bool(records)
        and records[0]["original_bytes"] != records[0]["mutated_bytes"]
        and reopened_bytes == bytes.fromhex(records[0]["mutated_bytes"])
        and changed_offsets == {text_start + _ENTRY_OFFSET}
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "emulated result, stack, and flags preserved": all(
            _execute_function(original_code, ecx) == _execute_function(mutated_code, ecx) for ecx in (0, 1, 0xFFFFFFFF)
        ),
    }
    expect(
        all(checks.values()),
        {"checks": checks, "result": result, "records": records},
    )
