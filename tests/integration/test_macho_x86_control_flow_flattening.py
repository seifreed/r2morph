"""Object-only behavioral evidence for control-flow flattening on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_control_flow_flattening.o"
_FIXTURE_SHA256 = "522ed3ede88d1895c4d8a247e07aa64a7bb7db8c2e05e7700a4af45ad3472663"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_EXPECTED_EAX = 42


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
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_control_flow_flattening_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = ControlFlowFlatteningPass(
            {
                "max_functions_to_flatten": 1,
                "min_blocks_required": 3,
                "opaque_predicate_density": 4,
                "probability": 1.0,
                "seed": 7,
            }
        )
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
        disassembly = reopened.r2.cmdj(f"pdj {entry_function['size']} @ 0x{_ENTRY_ADDRESS:x}")

    file_offset = text_start + _ENTRY_ADDRESS - text_address
    original_code = original[file_offset : file_offset + entry_function["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_range = set(range(file_offset, file_offset + entry_function["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual CFF mutation": result["mutations_applied"] > 0
        and result["functions_mutated"] == 1
        and len(records) == 1,
        "Mach-O section layout and file size preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "writes limited to function bytes": bool(changed_offsets) and changed_offsets <= function_file_range,
        "NOP cave transformed": original_code[5:13] != function_code[5:13],
        "reopened code decodes as instructions": bool(disassembly) and len(functions) == 1,
        "Unicorn observables preserved": _execute_function(original_code) == _execute_function(function_code)
        and _execute_function(function_code)[0] == _EXPECTED_EAX,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})
