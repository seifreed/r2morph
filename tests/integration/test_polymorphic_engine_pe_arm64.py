"""Bounded pattern-only PolymorphicEngine evidence for PE ARM64."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const  # type: ignore[attr-defined]

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_polymorphic_engine.exe"
_FIXTURE_SHA256 = "0f2965323149872f9824ea7f27c562c3e8a131bf458f1974998d9a3d51b1a32e"
_ARCHITECTURE = ("arm", 64, "PE32+", "ARM64")
_CODE_BASE = 0x100000
_CODE_SIZE = 0x1000
_STACK_BASE = 0x104000
_STACK_SIZE = 0x1000
_STACK_TOP = _STACK_BASE + 0x800
_STOP_ADDRESS = _CODE_BASE + 0x800
_INSTRUCTION_SIZE = 4
_EXPECTED_RETURN_VALUE = 42
_NOP = bytes.fromhex("1f2003d5")
_OBSERVED_REGISTERS = (
    *(getattr(arm64_const, f"UC_ARM64_REG_X{index}") for index in range(31)),
    arm64_const.UC_ARM64_REG_SP,
    arm64_const.UC_ARM64_REG_NZCV,
    arm64_const.UC_ARM64_REG_PC,
)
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


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute(code: bytes, x0: int, x5: int) -> tuple[tuple[int, ...], bytes]:
    emulator: Any = Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[no-untyped-call]
    emulator.mem_map(_CODE_BASE, _CODE_SIZE, UC_PROT_ALL)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    stack_pointer = _STACK_TOP - 8
    emulator.mem_write(stack_pointer, _STOP_ADDRESS.to_bytes(8, "little"))
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, x0)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X5, x5)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, stack_pointer)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_CODE_BASE, _STOP_ADDRESS, count=128)
    return (
        tuple(emulator.reg_read(register) for register in _OBSERVED_REGISTERS),
        bytes(emulator.mem_read(_STACK_BASE, _STACK_SIZE)),
    )


@pytest.mark.integration
def test_pe_arm64_polymorphic_engine_pattern_profile_preserves_observables(tmp_path: Path) -> None:
    source_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = _architecture(binary)
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_file_start = int(text["paddr"])
        text_file_end = text_file_start + int(text["size"])
        function_file_start = text_file_start + address - int(text["vaddr"])
        function_file_end = function_file_start + size
        original = binary.read_bytes(address, size)
        inputs = ((0, 0), (1, 0xFFFFFFFFFFFFFFFF), (0xFFFFFFFE, 1), (0x12345678, 0x87654321))
        before = [_execute(original, x0, x5) for x0, x5 in inputs]

        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        mutated = binary.read_bytes(address, size)
        after = [_execute(mutated, x0, x5) for x0, x5 in inputs]
        binary.save()

    final_bytes = target.read_bytes()
    changed_offsets = {
        offset for offset, (old, new) in enumerate(zip(source_bytes, final_bytes, strict=True)) if old != new
    }
    instruction_file_start = function_file_start + _INSTRUCTION_SIZE
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        reopened_text = next(section for section in reopened.get_sections() if section.get("name") == ".text")

    checks = {
        "pinned PE ARM64 fixture": hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256,
        "PE32+ ARM64 image reopened": architecture == reopened_architecture == _ARCHITECTURE
        and support.supports("PE", "arm64"),
        "pattern-only profile made one actual mutation": result["PatternSubstitution_count"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov w5, wzr"
        and records[0]["mutated_bytes"] == "a500054a",
        "write stayed in the target instruction and .text": changed_offsets
        == set(range(instruction_file_start, instruction_file_start + _INSTRUCTION_SIZE))
        and changed_offsets <= set(range(function_file_start, function_file_end))
        and changed_offsets <= set(range(text_file_start, text_file_end))
        and len(final_bytes) == len(source_bytes)
        and final_bytes[:32] == source_bytes[:32]
        and reopened_text["paddr"] == text["paddr"]
        and reopened_text["size"] == text["size"],
        "all GPRs, SP, NZCV, PC, and stack match under Unicorn": after == before
        and all(state[0][0] == _EXPECTED_RETURN_VALUE and state[0][5] == 0 for state in after),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_pe_arm64_polymorphic_engine_rejects_unsupported_zero_move_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"]) + _INSTRUCTION_SIZE
        expect(binary.write_bytes(address, _NOP))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        target.read_bytes() == before and result["mutations_applied"] == 0 and not records,
        {"result": result, "records": [record.to_dict() for record in records]},
    )


@pytest.mark.integration
def test_pe_arm64_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    assert_disabled_profile_is_full_file_noop(_FIXTURE, tmp_path, "aaa")


@pytest.mark.integration
def test_pe_arm64_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    assert_partial_write_restores_full_file(_FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aaa")


@pytest.mark.integration
def test_pe_arm64_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    assert_validation_rejection_restores_full_file(_FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aaa")
