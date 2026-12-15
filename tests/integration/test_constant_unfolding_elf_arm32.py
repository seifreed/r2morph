"""Transactional and full-state evidence for ELF ARM32 constant unfolding."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, Uc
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
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_EXPECTED_RESULT = 42
_FUNCTION_ASSEMBLY = """\
.text
.global _start
.type _start,%function
_start:
    bl compute
    mov r7, #1
    svc #0
.size _start, .-_start
.global compute
.type compute,%function
compute:
    mov r2, #0
    add r2, r2, #42
    mov r0, r2
    bx lr
.size compute, .-compute
"""
_REGISTERS = (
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


def _build_elf_arm32(tmp_path: Path) -> Path:
    source = tmp_path / "constant_unfolding_arm32.s"
    target = tmp_path / "constant_unfolding_arm32.elf"
    source.write_text(_FUNCTION_ASSEMBLY, encoding="ascii")

    gcc = shutil.which("arm-linux-gnueabihf-gcc")
    if gcc is not None:
        run_command(
            [gcc, "-marm", "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", target, source],
            check=True,
            text=True,
        )
        return target

    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("ELF ARM32 fixture requires arm-linux-gnueabihf-gcc or clang and ld.lld")
    object_file = tmp_path / "constant_unfolding_arm32.o"
    run_command(
        [clang, "--target=armv7-linux-gnueabihf", "-c", "-marm", "-o", object_file, source],
        check=True,
        text=True,
    )
    run_command(
        [linker, "-m", "armelf_linux_eabi", "-e", "_start", "-static", "-o", target, object_file],
        check=True,
        text=True,
    )
    return target


def _compute_function(binary: Binary) -> tuple[int, int]:
    function = next(item for item in binary.get_functions() if item.get("name", "").removeprefix("sym.") == "compute")
    return int(function.get("addr", function.get("offset", 0))), int(function["size"])


def _run_arm32_function(code: bytes, address: int, nzcv: int) -> tuple[int, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emulator.mem_map(page, 3 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 2 * _PAGE_SIZE
    sp = page + _PAGE_SIZE
    emulator.reg_write(UC_ARM_REG_CPSR, 0x10 | (nzcv << 28))
    emulator.reg_write(UC_ARM_REG_SP, sp)
    emulator.reg_write(UC_ARM_REG_LR, stop)
    for index, register in enumerate(_REGISTERS):
        emulator.reg_write(register, (0x12340000 + index * 0x1111) & 0xFFFFFFFF)
    emulator.emu_start(address, stop, count=64)
    return (
        *(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_SP),
        emulator.reg_read(UC_ARM_REG_LR),
        emulator.reg_read(UC_ARM_REG_PC),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000000,
    )


def _configured_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass({"probability": probability, "max_unfolds_per_function": 1, "seed": 20261215})


@pytest.mark.integration
def test_elf_arm32_constant_unfolding_preserves_full_state_for_all_nzcv(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function_address, function_size = _compute_function(binary)
        original_function = binary.read_bytes(function_address, function_size)
        before = [_run_arm32_function(original_function, function_address, flags) for flags in range(16)]
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutated_function = binary.read_bytes(function_address, function_size)
        after = [_run_arm32_function(mutated_function, function_address, flags) for flags in range(16)]
        binary.save()

    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(mutated_function != original_function, "ELF ARM32 constant unfolding made no code change")
    expect(before == after, {"before": before, "after": after})
    expect(all(state[0] == _EXPECTED_RESULT for state in after), after)


@pytest.mark.integration
def test_elf_arm32_constant_unfolding_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero ELF ARM32 pass retained records")
    expect(target.read_bytes() == original, "probability-zero ELF ARM32 pass changed the full image")


@pytest.mark.integration
def test_elf_arm32_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    write_state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                first_changed = next(
                    index
                    for index, (before, after) in enumerate(zip(original_bytes, data, strict=True))
                    if before != after
                )
                partial_length = first_changed + 1
                expect(partial_length < len(data), "ARM32 constant write has no partial-write range")
                write_state.update(address=address, size=len(data))
                expect(real_write(address, data[:partial_length]), "could not inject partial ARM32 constant write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size", 0) > 1, "ARM32 constant pass did not reach injected partial write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial ARM32 constant write changed the full ELF image")


@pytest.mark.integration
def test_elf_arm32_constant_unfolding_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(*_args: Any) -> dict[str, Any]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(validation_manager=RejectValidation())
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the ARM32 constant mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the full ELF ARM32 image")


@pytest.mark.integration
def test_elf_arm32_constant_unfolding_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected ELF ARM32 constant validation failure")

    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator was not called for the ARM32 constant mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation exception changed the full ELF ARM32 image")
