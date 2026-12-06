"""Object-only behavioral evidence for CodeMobility on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDI, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_code_mobility.o"
_FIXTURE_SHA256 = "643f5fa6667cec2b2dc8602036277811595fcc00fcf0f78d52269a813c225ff9"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, entry_offset: int) -> tuple[int, int, int, int]:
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
    emulator.emu_start(_CODE_BASE + entry_offset, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_EDI),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_code_mobility_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        architecture = _architecture(binary)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 20261206})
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
        code = reopened.read_bytes(text_address, text["size"])
        disassembly = reopened.r2.cmdj(f"pdj {entry_function['size']} @ 0x{_ENTRY_ADDRESS:x}")

    file_range = set(range(text_start, text_start + text["size"]))
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_offset = text_start + _ENTRY_ADDRESS - text_address
    entry_file_range = set(range(function_file_offset, function_file_offset + entry_function["size"]))
    original_code = original[text_start : text_start + text["size"]]
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual code block moved": result["blocks_moved"] == 1 and len(records) == 1,
        "section layout and object header preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "writes remain inside executable section": bool(changed_offsets) and changed_offsets <= file_range,
        "entry trampoline and out-of-function cave both changed": bool(changed_offsets & entry_file_range)
        and bool(changed_offsets - entry_file_range)
        and code != original_code,
        "reopened entry decodes": bool(disassembly),
        "Unicorn observables preserved": _execute_function(original_code, _ENTRY_ADDRESS - text_address)
        == _execute_function(code, _ENTRY_ADDRESS - text_address)
        and _execute_function(code, _ENTRY_ADDRESS - text_address)[:2] == (7, 4),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})
