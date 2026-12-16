"""Bounded substitution-only PolymorphicEngine evidence for Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_nop_insertion.o"
_FIXTURE_SHA256 = "b6452abdf552c924300dae24f439fc66eef95ac2b544a12a58cc74001028bc31"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_ENGINE_CONFIG = {
    "seed": 4,
    "force_different": True,
    "max_iterations": 2,
    "enable_substitution": True,
    "enable_pattern_substitution": False,
    "enable_dead_code": False,
    "enable_reordering": False,
    "enable_flattening": False,
    "enable_virtualization": False,
    "enable_string_obfuscation": False,
    "enable_mobility": False,
    "enable_outlining": False,
}


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _declare_fixture_function(binary: Binary) -> None:
    if binary.r2 is None:
        raise AssertionError("r2 analysis is required for the pinned fixture")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None


def _execute(code: bytes, entry_offset: int) -> tuple[int, int, int, int, int, int]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    return_address = _CODE_BASE + len(code)
    initial_esp = _STACK_TOP - 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0x1234)
    emulator.reg_write(UC_X86_REG_ECX, 0x5678)
    emulator.reg_write(UC_X86_REG_EDX, 0x9ABC)
    emulator.reg_write(UC_X86_REG_EBP, 0xDEF0)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE + entry_offset, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ECX),
        emulator.reg_read(UC_X86_REG_EDX),
        emulator.reg_read(UC_X86_REG_EBP),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_polymorphic_engine_substitution_profile_preserves_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions from this Mach-O object.
        _declare_fixture_function(binary)
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        mutation_pass.engine.mutations["InstructionSubstitution"].probability = 1.0
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_text = next(section for section in reopened.get_sections() if section["name"].endswith("__text"))
        reopened_architecture = _architecture(reopened)
        disassembly = reopened.r2.cmdj(f"pdj {text['size']} @ 0x{text_address:x}")

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    text_file_range = set(range(text_start, text_start + text["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "substitution-only profile made one real mutation": result["mutations_applied"] == 1
        and result["InstructionSubstitution_count"] == 1
        and len(records) == 1,
        "write stayed in the text section without changing layout": bool(changed_offsets)
        and changed_offsets <= text_file_range
        and reopened_text["paddr"] == text["paddr"]
        and reopened_text["size"] == text["size"]
        and len(mutated) == len(original)
        and mutated[:28] == original[:28],
        "reopened code decodes": bool(disassembly),
        "Unicorn observables preserved": _execute(original_code, 0) == _execute(mutated_code, 0),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_x86_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    assert_disabled_profile_is_full_file_noop(_FIXTURE, tmp_path, "aa")


@pytest.mark.integration
def test_macho_x86_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    assert_partial_write_restores_full_file(
        _FIXTURE, tmp_path, _ENGINE_CONFIG, "InstructionSubstitution", "aa", _declare_fixture_function
    )


@pytest.mark.integration
def test_macho_x86_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    assert_validation_rejection_restores_full_file(
        _FIXTURE, tmp_path, _ENGINE_CONFIG, "InstructionSubstitution", "aa", _declare_fixture_function
    )
