"""Bounded pattern-only PolymorphicEngine evidence for ELF ARM32/A32."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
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

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pattern_substitution_elf_arm32.o"
_CODE_ADDRESS = 0x1000
_STOP_ADDRESS = 0x2000
_PAGE_SIZE = 0x1000
_EXPECTED_RETURN = 45
_MIN_ROLLBACK_WRITE_ATTEMPTS = 2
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
_NO_MUTATION_ENGINE_CONFIG = {
    **_ENGINE_CONFIG,
    "enable_pattern_substitution": False,
}
_FLAGS = tuple(value << 28 for value in range(16))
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


def _emulate(code: bytes, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_ADDRESS, 2 * _PAGE_SIZE)
    emulator.mem_write(_CODE_ADDRESS, code)
    for index, register in enumerate(_GPRS):
        emulator.reg_write(register, 0x11111111 * (index + 1))
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _CODE_ADDRESS + _PAGE_SIZE)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_ADDRESS, _STOP_ADDRESS, count=16)
    return tuple(
        emulator.reg_read(register)
        for register in (*_GPRS, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
    )


@pytest.mark.integration
def test_elf_arm32_polymorphic_engine_pattern_profile_preserves_a32_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = next(
            function for function in binary.get_functions() if function["name"].endswith("pattern_substitution_fixture")
        )
        before_code = binary.read_bytes(function["addr"], function["size"])
        before = tuple(_emulate(before_code, flags) for flags in _FLAGS)
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        after_code = binary.read_bytes(function["addr"], function["size"])
        after = tuple(_emulate(after_code, flags) for flags in _FLAGS)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    expect(mutation_pass.get_support().supports("ELF", "arm"))
    expect(result["PatternSubstitution_count"] == 1 and result["mutations_applied"] == 1, result)
    expect(len(records) == 1 and records[0]["original_disasm"] == "mov r4, 0")
    expect(before_code[:4] == bytes.fromhex("0040a0e3") and after_code[:4] == bytes.fromhex("044024e0"))
    expect(after == before and all(state[0] == _EXPECTED_RETURN and state[4] == 0 for state in after))


@pytest.mark.integration
def test_elf_arm32_polymorphic_engine_disabled_profile_is_a_full_file_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        mutation_pass = PolymorphicEnginePass(_NO_MUTATION_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)

    expect(target.read_bytes() == original_image)
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


@pytest.mark.integration
def test_elf_arm32_polymorphic_engine_restores_partial_write_failure(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    write_attempts = 0

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        original_write_bytes = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal write_attempts
            write_attempts += 1
            if write_attempts == 1:
                # Simulate a short write to the four-byte A32 instruction. The
                # next write is the pass's own rollback and must succeed.
                original_write_bytes(address, data[:2])
                return False
            return original_write_bytes(address, data)

        binary.write_bytes = partial_write_once  # type: ignore[method-assign]
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)

    expect(write_attempts >= _MIN_ROLLBACK_WRITE_ATTEMPTS, write_attempts)
    expect(target.read_bytes() == original_image, "partial A32 write changed fixture bytes")
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


@pytest.mark.integration
def test_elf_arm32_polymorphic_engine_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validated_records: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        pattern_pass = mutation_pass.engine.mutations["PatternSubstitution"]
        pattern_pass._validation_manager = SimpleNamespace(
            validate_mutation=lambda _binary, record: (
                validated_records.append(record) or SimpleNamespace(passed=False)
            )
        )
        result = mutation_pass.apply(binary)

    expect(len(validated_records) == 1, validated_records)
    expect(target.read_bytes() == original_image, "rejected A32 edit changed fixture bytes")
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


@pytest.mark.integration
def test_elf_arm32_polymorphic_engine_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validated_records: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        pattern_pass = mutation_pass.engine.mutations["PatternSubstitution"]

        def fail_validation(_binary: Any, record: dict[str, Any]) -> Any:
            validated_records.append(record)
            raise RuntimeError("synthetic validator failure")

        pattern_pass._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
        with pytest.raises(RuntimeError, match="synthetic validator failure"):
            mutation_pass.apply(binary)

    expect(len(validated_records) == 1, validated_records)
    expect(target.read_bytes() == original_image, "validator exception changed fixture bytes")
    expect(mutation_pass.get_records() == [])
