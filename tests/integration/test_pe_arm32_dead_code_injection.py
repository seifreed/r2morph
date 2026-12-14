"""Verify bounded PE ARMNT Thumb dead-code replacement on a pinned NOP fixture."""

from __future__ import annotations

import hashlib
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
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.s"
_FIXTURE_SHA256 = "fe02808988d15ee78987c2439cd482a3be2f4b88c02a9b48a3c19d445813f611"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_INSTRUCTIONS = 6
_FUNCTION_BYTES = 12
_INSTRUCTION_BYTES = 2
_ORIGINAL_NOP = bytes.fromhex("00bf")
_EXPECTED_SELF_MOVE = bytes.fromhex("3646")
_RETURN_SENTINEL = 0x500000
_FLAGS = tuple(nzcv << 28 for nzcv in range(16))


def _emulate_thumb(code: bytes, flags: int) -> tuple[Any, ...]:
    base, stack, sentinel = 0x1000, 0x700000, _RETURN_SENTINEL
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(stack, 0x1000)
    stack_before = bytes((index * 29 + 7) & 0xFF for index in range(0x1000))
    emulator.mem_write(stack, stack_before)
    emulator.mem_map(sentinel, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    for register, value in zip(
        (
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
            UC_ARM_REG_LR,
        ),
        (
            0xDEADBEEF,
            0x12345678,
            0x87654321,
            0x0F0F0F0F,
            0x11223344,
            0x55667788,
            0x99AABBCC,
            0x13572468,
            0x24681357,
            0xABCDEF01,
            0x10203040,
            0x55667788,
            0x89ABCDEF,
            stack + 0x800,
            sentinel | 1,
        ),
        strict=True,
    ):
        emulator.reg_write(register, value)
    emulator.emu_start(base | 1, sentinel, count=32)
    registers = tuple(
        emulator.reg_read(register)
        for register in (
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
            UC_ARM_REG_LR,
            UC_ARM_REG_CPSR,
            UC_ARM_REG_PC,
        )
    )
    return (*registers, bytes(emulator.mem_read(stack, 0x1000)))


def _apply_preview(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": _INSTRUCTION_BYTES,
                "code_complexity": "medium",
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


def _configured_pass(probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass(
        {
            "probability": probability,
            "max_injections_per_function": 1,
            "min_padding_size": _INSTRUCTION_BYTES,
            "code_complexity": "medium",
            "seed": 1337,
        }
    )


@pytest.mark.integration
def test_pe_arm32_dead_code_injection_replaces_only_pinned_thumb_nop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        instructions = binary.get_function_disasm(entry)
        original_code = binary.read_bytes(entry, text["size"])
        original_padding = binary.read_bytes(entry + _INSTRUCTION_BYTES, _INSTRUCTION_BYTES)

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    padding_file_offset = text["paddr"] + entry + _INSTRUCTION_BYTES - text["vaddr"]

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_padding = reopened.read_bytes(entry + _INSTRUCTION_BYTES, _INSTRUCTION_BYTES)
        rewritten_instructions = reopened.get_function_disasm(entry)
        mutated_code = reopened.read_bytes(entry, text["size"])

    original_states = tuple(_emulate_thumb(original_code, flags) for flags in _FLAGS)
    mutated_states = tuple(_emulate_thumb(mutated_code, flags) for flags in _FLAGS)

    checks = {
        "assembly source present": _FIXTURE_SOURCE.is_file(),
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT header": header_before["machine"] == _PE_ARMNT_MACHINE,
        "Thumb PE target": (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "one 12-byte Thumb function with one NOP": len(instructions) == _FUNCTION_INSTRUCTIONS
        and sum(instruction["size"] for instruction in instructions) == _FUNCTION_BYTES
        and instructions[1]["disasm"] == "nop"
        and instructions[1]["size"] == _INSTRUCTION_BYTES
        and instructions[-1]["disasm"] == "bx lr",
        "one distinct NOP replacement recorded": result["injection_points_found"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes == _ORIGINAL_NOP.hex()
        and records[0].mutated_bytes == _EXPECTED_SELF_MOVE.hex(),
        "replacement is a fixed-width Thumb self-MOV": original_padding == _ORIGINAL_NOP
        and rewritten_padding == _EXPECTED_SELF_MOVE
        and len(rewritten_padding) == _INSTRUCTION_BYTES
        and rewritten_instructions[1]["disasm"] == "mov r6, r6",
        "only the Thumb NOP bytes changed": changed_offsets
        == set(range(padding_file_offset, padding_file_offset + _INSTRUCTION_BYTES)),
        "Thumb execution state preserved and returned to sentinel for all NZCV states": original_states
        == mutated_states
        and all(state[-2] == _RETURN_SENTINEL for state in original_states),
        "image size and headers preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "PE remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"]) == ("arm", 16),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm32_dead_code_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["injection_points_found"] == 1, result)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARMNT dead-code records")
    expect(not writes, f"probability=0 attempted binary writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_arm32_dead_code_rejects_non_nop_padding_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        padding_offset = int(text["paddr"]) + entry + _INSTRUCTION_BYTES - int(text["vaddr"])

    unsafe = bytearray(target.read_bytes())
    unsafe[padding_offset : padding_offset + _INSTRUCTION_BYTES] = b"\xcc\xcc"
    target.write_bytes(unsafe)
    unsafe_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(result["injection_points_found"] == 0, result)
    expect(not mutation_pass.get_records(), "unsafe non-NOP padding retained a mutation record")
    expect(not writes, f"unsafe non-NOP padding attempted binary writes: {writes!r}")
    expect(target.read_bytes() == unsafe_image, "unsafe non-NOP padding changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_arm32_dead_code_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    partial_write_observed = False

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        padding_address = entry + _INSTRUCTION_BYTES
        original_padding = binary.read_bytes(padding_address, _INSTRUCTION_BYTES)
        write_bytes = binary.write_bytes

        def fail_after_partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_observed
            if address == padding_address and data != original_padding and not partial_write_observed:
                partial_write_observed = True
                expect(write_bytes(address, data[:1]), "could not inject the first byte of a partial Thumb write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(padding_address, _INSTRUCTION_BYTES) == original_padding)

    expect(partial_write_observed, "the partial-write test never changed the target byte")
    expect(result["injection_points_found"] == 1, result)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a mutation record")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_arm32_dead_code_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _configured_pass()
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "PE ARMNT dead-code mutation did not reach validator rejection")
    expect(result["mutations_applied"] == 0, result)
    expect(result["injection_points_found"] == 1, result)
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARMNT dead-code records")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_arm32_dead_code_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    validation_error = RuntimeError("synthetic PE ARMNT dead-code validator failure")

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _configured_pass()
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError, match="synthetic PE ARMNT dead-code validator failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained a mutation record")
    expect(target.read_bytes() == original_image, "validator exception changed the complete PE ARMNT image")
