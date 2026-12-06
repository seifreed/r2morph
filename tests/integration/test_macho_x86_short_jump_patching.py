"""Object-only evidence for ShortJumpPatching on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_short_jump_patching.o"
_FIXTURE_SHA256 = "a4b4bbb4bfd4f7c6acac36b98f293a62f8dadcb70bc907e48f7eb26d54e74ee6"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are preserved by both paths.
_SEED = 1337
_PATCH_SIZE = 9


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
def test_macho_x86_short_jump_patching_preserves_count_zero_branch(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover object-file functions consistently.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    mutation_address = records[0]["start_address"] if len(records) == 1 else -1
    mutation_offset = text_start + mutation_address - text_address
    patch_size = len(bytes.fromhex(records[0]["mutated_bytes"])) if len(records) == 1 else 0
    patch_offsets = set(range(mutation_offset, mutation_offset + patch_size))
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        patched_bytes = reopened.read_bytes(mutation_address, patch_size)

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic count-zero patch": result["total_patched"] == 1
        and result["functions_patched"] == 1
        and len(functions) == 1
        and len(records) == 1
        and records[0]["metadata"]["original_mnemonic"] == "jecxz",
        "replacement uses local count guard and near jump": patched_bytes[:2] == bytes.fromhex("e302")
        and patched_bytes[2:4] == bytes.fromhex("eb05")
        and patched_bytes[4:5] == b"\xe9"
        and patch_size == _PATCH_SIZE,
        "only the count branch and its NOP slack changed": bool(changed_offsets)
        and changed_offsets <= patch_offsets
        and original[mutation_offset : mutation_offset + 2] == bytes.fromhex("e30d"),
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated branch, stack, and flags preserved": all(
            _execute_function(original_code, ecx) == _execute_function(mutated_code, ecx) for ecx in (0, 1, 0xFFFFFFFF)
        ),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "patched_bytes": patched_bytes.hex(),
            "changed_offsets": sorted(changed_offsets),
            "patch_offsets": sorted(patch_offsets),
        },
    )
