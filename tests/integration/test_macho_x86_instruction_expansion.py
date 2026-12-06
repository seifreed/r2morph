"""Structural and emulated evidence for i386 Mach-O instruction expansion."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_instruction_expansion.o"
_FIXTURE_SHA256 = "110d07fb996ec3fb698d4bd387c5677e3c20d36163c1eb515462172c65a51d5c"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_MINIMUM_FUNCTION_SIZE = 20
_FUNCTION_SIZE = 25
_FUNCTION_INSTRUCTION_COUNT = 10
_FUNCTION_OFFSET = 1
_EXPANDED_INSTRUCTION_OFFSET = _FUNCTION_OFFSET
_RET_OFFSET = 24
_DEFINED_STATUS_FLAGS = 0x8C5  # CF, PF, ZF, SF, and OF; AF is undefined by SHL.
_INPUT_EAX_VALUES = (0, 1, 0x40000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_ORIGINAL_INSTRUCTION = bytes.fromhex("d1e0")
_EXPANDED_INSTRUCTION = bytes.fromhex("01c0")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_body(code: bytes, initial_eax: int) -> tuple[int, int, int]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_X86_REG_EAX, initial_eax)
    emulator.reg_write(UC_X86_REG_ECX, 0)
    emulator.reg_write(UC_X86_REG_EFLAGS, 0x2)
    # Stop at the shared RET so the comparison covers SHL/ADD and the following
    # JZ branch without relying on a native i386 runtime or return address.
    emulator.emu_start(base, base + _RET_OFFSET)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ECX),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _DEFINED_STATUS_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_instruction_expansion_preserves_defined_flags_and_branch(
    tmp_path: Path,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover this object-only fixture function reliably.
        function_address = text_address + _FUNCTION_OFFSET
        binary.r2.cmd(f"af @ {function_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 1.0,
                "max_expansions_per_function": 1,
                "max_expansion_size": 4,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    instruction_file_offset = text_start + _EXPANDED_INSTRUCTION_OFFSET
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_changed_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _EXPANDED_INSTRUCTION, strict=True))
        if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        rewritten_instruction = reopened.read_bytes(text_address + _EXPANDED_INSTRUCTION_OFFSET, 2)
        disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address + _FUNCTION_OFFSET}")
        expanded_disasm = disassembly[0]["disasm"]

    original_code = original[text_start + _FUNCTION_OFFSET : text_start + text["size"]]
    mutated_code = mutated[text_start + _FUNCTION_OFFSET : text_start + text["size"]]
    emulation_results = [
        (_emulate_body(original_code, initial_eax), _emulate_body(mutated_code, initial_eax))
        for initial_eax in _INPUT_EAX_VALUES
    ]
    checks = {
        "pinned i386 Mach-O object fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 architecture preserved": architecture == reopened_architecture == _ARCHITECTURE,
        "single exact-width instruction expansion": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["total_expansions"] == 1
        and result["size_increase_bytes"] == 0
        and len(functions) == 1
        and _FUNCTION_SIZE >= _MINIMUM_FUNCTION_SIZE
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "shl eax, 1"
        and records[0]["mutated_disasm"] == "add eax, eax",
        "exact two-byte D1E0 to 01C0 encoding": original[instruction_file_offset : instruction_file_offset + 2]
        == _ORIGINAL_INSTRUCTION
        and rewritten_instruction == _EXPANDED_INSTRUCTION
        and expanded_disasm == "add eax, eax",
        "only the candidate instruction bytes changed": changed_offsets == expected_changed_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated)
        and original[:text_start] == mutated[:text_start],
        "object reopens and retains function body": len(disassembly) >= _FUNCTION_INSTRUCTION_COUNT
        and disassembly[-1]["disasm"] == "ret",
        "Unicorn preserves EAX, defined flags, and JZ result": all(
            before == after and before[1] == (2 if before[0] == 0 else 1) for before, after in emulation_results
        ),
    }
    # AF is deliberately excluded: SHL leaves it undefined, so requiring it to
    # match ADD would assert a behavior the x86 architecture does not guarantee.
    expect(all(checks.values()), {**checks, "emulation_results": emulation_results})
