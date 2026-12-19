"""Verify bounded PE ARMNT Thumb register-substitution preview behavior."""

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
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_register_substitution_thumb.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_register_substitution_thumb.s"
_FIXTURE_SHA256 = "2bbe8d4eb5f688d72fc5a1a030df1b11f623ede590433f141d64a65b1899622f"
_PE_ARMNT_MACHINE = 0x1C4
_INSTRUCTION_BYTES = 2
_FUNCTION_BYTES = 14
_FUNCTION_INSTRUCTIONS = 7
_RETURN_VALUE = 42
_SECONDARY_RETURN_VALUE = 2
_RETURN_SENTINEL = 0x500000
_EXPECTED_MUTATIONS = 2
_EXPECTED_REWRITE_OFFSETS = {
    6: (bytes.fromhex("0122"), bytes.fromhex("0123")),
    8: (bytes.fromhex("521c"), bytes.fromhex("5b1c")),
}
_FLAGS = tuple(nzcv << 28 for nzcv in range(16))
_OBSERVABLE_REGISTERS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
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


def _emulate_thumb(code: bytes, flags: int) -> tuple[int, ...]:
    base, stack, sentinel = 0x1000, 0x700000, _RETURN_SENTINEL
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(stack, 0x1000)
    emulator.mem_map(sentinel, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    emulator.reg_write(UC_ARM_REG_R0, 0xDEADBEEF)
    emulator.reg_write(UC_ARM_REG_R3, 0x11223344)
    emulator.reg_write(UC_ARM_REG_R4, 0x55667788)
    emulator.reg_write(UC_ARM_REG_R5, 0x99AABBCC)
    emulator.reg_write(UC_ARM_REG_R6, 0xDDEEFF00)
    emulator.reg_write(UC_ARM_REG_R7, 0x13572468)
    emulator.reg_write(UC_ARM_REG_R8, 0x24681357)
    emulator.reg_write(UC_ARM_REG_R9, 0xABCDEF01)
    emulator.reg_write(UC_ARM_REG_R10, 0x10FEDCBA)
    emulator.reg_write(UC_ARM_REG_R11, 0x22334455)
    emulator.reg_write(UC_ARM_REG_R12, 0x66778899)
    emulator.reg_write(UC_ARM_REG_SP, stack + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, sentinel | 1)
    emulator.emu_start(base | 1, sentinel, count=32)
    return tuple(emulator.reg_read(register) for register in _OBSERVABLE_REGISTERS)


def _apply_preview(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm32_register_substitution_renames_only_local_thumb_register(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        expected_rewrites = {entry + offset: values for offset, values in _EXPECTED_REWRITE_OFFSETS.items()}
        instructions = binary.get_function_disasm(entry)
        original_code = binary.read_bytes(entry, text["size"])
        original_rewrites = {address: binary.read_bytes(address, _INSTRUCTION_BYTES) for address in expected_rewrites}

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_file_changes = {
        text["paddr"] + address - text["vaddr"] + offset
        for address, (before, after) in expected_rewrites.items()
        for offset, (before_byte, after_byte) in enumerate(zip(before, after, strict=True))
        if before_byte != after_byte
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_bytes = {address: reopened.read_bytes(address, _INSTRUCTION_BYTES) for address in expected_rewrites}
        rewritten_instructions = reopened.get_function_disasm(entry)
        mutated_code = reopened.read_bytes(entry, text["size"])

    original_states = tuple(_emulate_thumb(original_code, flags) for flags in _FLAGS)
    mutated_states = tuple(_emulate_thumb(mutated_code, flags) for flags in _FLAGS)

    checks = {
        "assembly source present": _FIXTURE_SOURCE.is_file(),
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT header": header_before.get("machine") == _PE_ARMNT_MACHINE,
        "Thumb PE target": (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "minimal function shape": len(instructions) == _FUNCTION_INSTRUCTIONS
        and sum(instruction["size"] for instruction in instructions) == _FUNCTION_BYTES
        and [instruction["disasm"] for instruction in instructions]
        == [
            "movs r0, 0x2a",
            "movs r1, 1",
            "adds r1, r1, 1",
            "movs r2, 1",
            "adds r2, r2, 1",
            "mov r4, r4",
            "bx lr",
        ],
        "one register renamed through both instructions": result["registers_substituted"] == 1
        and result["mutations_applied"] == _EXPECTED_MUTATIONS
        and [(record.original_disasm, record.mutated_disasm) for record in records]
        == [("movs r2, 1", "movs r3, 1"), ("adds r2, r2, 1", "adds r3, r3, 1")],
        "both rewrites retain 16-bit Thumb width": all(
            original_rewrites[address] == before and rewritten_bytes[address] == after
            for address, (before, after) in expected_rewrites.items()
        ),
        "only the renamed-register encoding bytes changed": changed_offsets == expected_file_changes,
        "multi-register return and return instruction preserved": rewritten_instructions[0]["disasm"]
        == f"movs r0, 0x{_RETURN_VALUE:x}"
        and rewritten_instructions[1]["disasm"] == "movs r1, 1"
        and rewritten_instructions[2]["disasm"] == "adds r1, r1, 1"
        and rewritten_instructions[-1]["disasm"] == "bx lr",
        "ABI-observable Thumb state preserved across flags": original_states == mutated_states
        and all(
            state[0] == _RETURN_VALUE and state[1] == _SECONDARY_RETURN_VALUE and state[-1] == _RETURN_SENTINEL
            for state in original_states
        ),
        "image size and headers preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "PE remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"]) == ("arm", 16),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm32_register_substitution_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 0.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained register-substitution records")
    expect(not write_attempts, f"probability-zero run attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == original, "probability-zero run changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_register_substitution_rejects_oversized_rewrite_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    assembly_attempts: list[str] = []
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        real_assemble = binary.assemble
        real_write = binary.write_bytes

        def oversized_assemble(instruction: str, address: int) -> bytes | None:
            assembly_attempts.append(instruction)
            if instruction in {"movs r3, 1", "adds r3, r3, 1"}:
                return bytes(4)
            return real_assemble(instruction, address)

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "assemble", oversized_assemble)
        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        any(instruction in {"movs r3, 1", "adds r3, r3, 1"} for instruction in assembly_attempts),
        f"pinned register rewrite was not exercised: {assembly_attempts!r}",
    )
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "oversized rewrite retained register-substitution records")
    expect(not write_attempts, f"oversized rewrite attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == original, "oversized rewrite changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_register_substitution_partial_group_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    injected_addresses: list[int] = []
    completed_forward_writes = 0

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        original_rewrites = {
            entry + offset: original_bytes
            for offset, (original_bytes, _rewritten_bytes) in _EXPECTED_REWRITE_OFFSETS.items()
        }
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            nonlocal completed_forward_writes
            original_bytes = original_rewrites.get(address)
            current = binary.read_bytes(address, len(data))
            if original_bytes is not None and data not in (current, original_bytes):
                if completed_forward_writes == 0:
                    completed_forward_writes += 1
                    return real_write(address, data)
                injected_addresses.append(address)
                expect(len(data) == _INSTRUCTION_BYTES, "expected a fixed-width Thumb register rewrite")
                expect(real_write(address, data[:1]), "could not inject a partial Thumb instruction write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(completed_forward_writes == 1 and injected_addresses, "group did not fail after one successful write")
    expect(result["mutations_applied"] == 0 and result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "partial group rollback retained mutation records")
    expect(target.read_bytes() == original, "partial group rollback changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_register_substitution_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "pe-armnt-register-substitution-rejection")
    target = session.start(_FIXTURE)
    validation_calls: list[dict[str, Any]] = []

    class RejectEverySubstitution:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int) -> dict[str, Any]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
            validation_calls.append(record)
            return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 3,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        mutation_pass.bind_runtime(
            validation_manager=RejectEverySubstitution(), session=session, checkpoint_per_mutation=True
        )
        result = mutation_pass.run(binary)
        binary.save()

    expect(validation_calls, "validator did not inspect the Thumb register rewrite")
    expect(
        all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls),
        "validation did not inspect changed instruction bytes",
    )
    expect(result["mutations_applied"] == 0 and result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained register-substitution records")
    expect(target.read_bytes() == original, "validator rejection changed the complete PE image")
