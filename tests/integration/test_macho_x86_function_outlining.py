"""Object-only behavioral evidence for FunctionOutlining on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDI, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_function_outlining.o"
_FIXTURE_SHA256 = "3c4d0ca66755c123063d48a02f2ce39fdd0d60ca56c33198ef9a7e0ebe55b405"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_EXPECTED_DISASSEMBLY_INSTRUCTIONS = 8


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_section(code: bytes, entry_offset: int) -> tuple[int, int, int, int]:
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
def test_macho_x86_function_outlining_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = FunctionOutliningPass(
            {"probability": 1.0, "max_functions": 1, "min_chunks": 2, "max_chunks": 2, "seed": 20261206}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_text = next(section for section in reopened.get_sections() if section["name"].endswith("__text"))
        reopened_architecture = _architecture(reopened)
        disassembly = reopened.r2.cmdj(f"pdj 8 @ 0x{_ENTRY_ADDRESS:x}")

    original_section = original[text_start : text_start + text["size"]]
    reopened_section = mutated[reopened_text["paddr"] : reopened_text["paddr"] + reopened_text["size"]]

    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    section_file_range = set(range(text_start, text_start + text["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual chunk relocation": result["functions_outlined"] == 1
        and result["chunks_relocated"] == 1
        and len(records) == 1,
        "section layout and object header preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "writes limited to executable section": bool(changed_offsets) and changed_offsets <= section_file_range,
        "outline cave and entry both changed": original_section[:0x100] != reopened_section[:0x100]
        and original_section[0x107 : 0x107 + 7] != reopened_section[0x107 : 0x107 + 7],
        "reopened entry decodes": len(disassembly or []) >= _EXPECTED_DISASSEMBLY_INSTRUCTIONS,
        "Unicorn observables preserved": _execute_section(original_section, _ENTRY_ADDRESS)
        == _execute_section(reopened_section, _ENTRY_ADDRESS)
        and _execute_section(reopened_section, _ENTRY_ADDRESS)[:2] == (12, 4),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})
