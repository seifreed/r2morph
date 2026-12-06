"""Object-only behavioral evidence for BlockReordering on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDI, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_block_reordering.o"
_FIXTURE_SHA256 = "8c79f51ac10f2a50157a6e909e0b2f252dfa6d7cf39443b57eba4748eb37e906"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_EXPECTED_REORDERED_BLOCKS = 4
_EXPECTED_DISASSEMBLY_INSTRUCTIONS = 8


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes) -> tuple[int, int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    return_address = _CODE_BASE + len(code)
    initial_esp = _STACK_TOP - 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_EDI),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_block_reordering_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # The object symbol starts at 0x100; define the whole function explicitly for radare2.
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 0})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_text = next(section for section in reopened.get_sections() if section["name"].endswith("__text"))
        reopened_architecture = _architecture(reopened)
        reopened.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        reopened._functions_cache = None
        functions = reopened.get_functions()
        entry_function = next(function for function in functions if function["addr"] == _ENTRY_ADDRESS)
        function_code = reopened.read_bytes(text_address + _ENTRY_ADDRESS, entry_function["size"])
        disassembly = reopened.r2.cmdj(f"pdj {_EXPECTED_DISASSEMBLY_INSTRUCTIONS} @ 0x{_ENTRY_ADDRESS:x}")

    file_offset = text_start + _ENTRY_ADDRESS - text_address
    original_code = original[file_offset : file_offset + entry_function["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_range = set(range(file_offset, file_offset + entry_function["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual four-block reorder": result["functions_mutated"] == 1
        and result["total_blocks_reordered"] == _EXPECTED_REORDERED_BLOCKS
        and result["functions_processed"] == 1
        and len(records) == 1,
        "Mach-O section layout preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "only function bytes changed": bool(changed_offsets) and changed_offsets <= function_file_range,
        "reopened code decodes as instructions": len(disassembly) >= _EXPECTED_DISASSEMBLY_INSTRUCTIONS
        and bool(function_code)
        and len(functions) == 1,
        "Unicorn observables preserved": _execute_function(original_code) == _execute_function(function_code)
        and _execute_function(function_code)[:2] == (0, 0),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})
