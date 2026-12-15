"""Bounded Unicorn evidence for the Mach-O ARM32/A32 engine profile."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_pattern_substitution.o"
_FIXTURE_SHA256 = "e4fdbd4a0ed41cd25bd2f4662789e859183861f13f8a15205f4b4099cb859295"
_CODE_BASE = 0x1000
_CODE_SIZE = 0x1000
_STACK_BASE = 0x700000
_STACK_SIZE = 0x10000
_STOP_ADDRESS = 0x600000
_FUNCTION_SIZE = 16
_INSTRUCTION_SIZE = 4
_ARCH_BITS = 32
_EXPECTED_RETURN = 45
_BEFORE = bytes.fromhex("0040a0e3")
_AFTER = bytes.fromhex("044024e0")
_INITIAL_FLAGS = tuple(value << 28 for value in range(16))
_GPRS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
)
_OBSERVED_REGISTERS = (*_GPRS, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
_ENGINE_CONFIG = {
    "seed": 20261206,
    "force_different": True,
    "max_iterations": 2,
    "enable_substitution": False,
    "enable_pattern_substitution": True,
    "enable_dead_code": False,
    "enable_reordering": False,
    "enable_flattening": False,
    "enable_virtualization": False,
    "enable_string_obfuscation": False,
    "enable_mobility": False,
    "enable_outlining": False,
}


def _emulate(code: bytes, flags: int) -> tuple[tuple[int, ...], bytes]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, _CODE_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_pointer = _STACK_BASE + 0x8000
    emulator.mem_map(_STOP_ADDRESS, 0x1000)
    emulator.mem_write(_STOP_ADDRESS, bytes.fromhex("1eff2fe1"))
    for index, register in enumerate(_GPRS):
        emulator.reg_write(register, 0x11111111 * (index + 1))
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    stack_before = bytes(range(96))
    emulator.mem_write(stack_pointer - len(stack_before), stack_before)
    emulator.emu_start(_CODE_BASE, _STOP_ADDRESS, count=16)
    return (
        tuple(emulator.reg_read(register) for register in _OBSERVED_REGISTERS),
        bytes(emulator.mem_read(stack_pointer - len(stack_before), len(stack_before))),
    )


def _declare_fixture_function(binary: Binary) -> None:
    # Rizin does not infer a function from this minimal MH_OBJECT symbol.
    if binary.r2 is None:
        raise AssertionError("r2 analysis is required for the pinned fixture")
    binary.r2.cmd("af @ 0")
    binary._functions_cache = None


@pytest.mark.integration
def test_macho_arm32_polymorphic_engine_pattern_profile_preserves_observables(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256, "fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if str(section.get("name", "")).endswith("__text"))
        text_start = int(text["paddr"])
        text_end = text_start + int(text["size"])
        code_before = binary.read_bytes(int(text["vaddr"]), _FUNCTION_SIZE)
        before = tuple(_emulate(code_before, flags) for flags in _INITIAL_FLAGS)
        _declare_fixture_function(binary)

        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        code_after = binary.read_bytes(int(text["vaddr"]), _FUNCTION_SIZE)
        binary.save()

    mutated_image = target.read_bytes()
    changed_offsets = {
        index for index, (old, new) in enumerate(zip(original_image, mutated_image, strict=True)) if old != new
    }
    instruction_file_offset = text_start + int(text["vaddr"]) - int(text["vaddr"])
    expected_offsets = {
        instruction_file_offset + index
        for index, (old, new) in enumerate(zip(_BEFORE, _AFTER, strict=True))
        if old != new
    }
    after = tuple(_emulate(code_after, flags) for flags in _INITIAL_FLAGS)

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        reopened_text = next(
            section for section in reopened.get_sections() if str(section.get("name", "")).endswith("__text")
        )

    expect(
        architecture["format"] == "MACH0"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _ARCH_BITS
        and architecture["endian"] == "little"
        and architecture["machine"] == "v7",
        "fixture must be little-endian Mach-O ARMv7",
    )
    expect(
        support.supports("Mach-O", "arm")
        and result.get("PatternSubstitution_count") == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov r4, 0"
        and records[0]["mutated_disasm"] == "eor r4, r4, r4"
        and code_before[:4] == _BEFORE
        and code_after[:4] == _AFTER,
        {"result": result, "records": records},
    )
    expect(
        changed_offsets == expected_offsets and all(text_start <= offset < text_end for offset in changed_offsets),
        f"engine wrote outside the selected A32 instruction: {changed_offsets!r}",
    )
    expect(
        after == before
        and all(state[0][0] == _EXPECTED_RETURN and state[0][4] == 0 for state in after)
        and all((state[0][-2] & 0xF0000000) == flags for state, flags in zip(after, _INITIAL_FLAGS, strict=True)),
        "A32 GPR, SP, LR, CPSR, PC, stack and return value must match for every flags input",
    )
    expect(
        len(mutated_image) == len(original_image)
        and reopened_architecture == architecture
        and int(reopened_text["size"]) == int(text["size"]),
        "Mach-O object layout and architecture must survive reopening",
    )


@pytest.mark.integration
def test_macho_arm32_polymorphic_engine_rejects_flag_setting_move_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        candidate = binary.assemble("movs r4, #0", 0)
        if candidate is None or len(candidate) != _INSTRUCTION_SIZE:
            raise AssertionError("the flag-setting A32 test instruction could not be assembled")
        expect(binary.write_bytes(0, candidate))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        _declare_fixture_function(binary)
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(target.read_bytes() == before and result["mutations_applied"] == 0 and not mutation_pass.get_records())


@pytest.mark.integration
def test_macho_arm32_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    assert_disabled_profile_is_full_file_noop(_FIXTURE, tmp_path, "aa")


@pytest.mark.integration
def test_macho_arm32_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    assert_partial_write_restores_full_file(
        _FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aa", _declare_fixture_function
    )


@pytest.mark.integration
def test_macho_arm32_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    assert_validation_rejection_restores_full_file(
        _FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aa", _declare_fixture_function
    )
