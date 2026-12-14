"""Verify bounded PE ARMNT Thumb instruction-substitution behavior."""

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
    UC_ARM_REG_R8,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_dead_code_thumb.exe"
_FIXTURE_SHA256 = "fe02808988d15ee78987c2439cd482a3be2f4b88c02a9b48a3c19d445813f611"
_PE_ARMNT_MACHINE = 0x1C4
_NOP = bytes.fromhex("00bf")
_MOV_R8 = bytes.fromhex("c046")
_INSTRUCTION_BYTES = 2
_RETURN_SENTINEL = 0x500000
_FLAGS = tuple(nzcv << 28 for nzcv in range(16))


def _emulate_thumb(code: bytes, flags: int) -> tuple[int, ...]:
    base, stack, sentinel = 0x1000, 0x700000, _RETURN_SENTINEL
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(stack, 0x1000)
    emulator.mem_map(sentinel, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    for register, value in zip(
        (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR),
        (0xDEADBEEF, 0x12345678, 0x87654321, 0x11223344, 0x55667788, stack + 0x800, sentinel | 1),
        strict=True,
    ):
        emulator.reg_write(register, value)
    emulator.emu_start(base | 1, sentinel, count=32)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R3,
            UC_ARM_REG_R8,
            UC_ARM_REG_SP,
            UC_ARM_REG_LR,
            UC_ARM_REG_CPSR,
            UC_ARM_REG_PC,
        )
    )


def _apply_substitution(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_replaces_only_thumb_nop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        original_code = binary.read_bytes(entry, text["size"])
        nop_address = entry + 2
        instructions = binary.get_function_disasm(entry)
        original_nop = binary.read_bytes(nop_address, _INSTRUCTION_BYTES)

    result, records = _apply_substitution(target)
    mutated = target.read_bytes()
    file_offset = text["paddr"] + nop_address - text["vaddr"]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_nop = reopened.read_bytes(nop_address, _INSTRUCTION_BYTES)
        rewritten_instructions = reopened.get_function_disasm(entry)
        mutated_code = reopened.read_bytes(entry, text["size"])

    original_states = tuple(_emulate_thumb(original_code, flags) for flags in _FLAGS)
    mutated_states = tuple(_emulate_thumb(mutated_code, flags) for flags in _FLAGS)

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT Thumb target": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "function and return path preserved": [instruction["disasm"] for instruction in instructions]
        == ["movs r0, 0x2a", "nop", "mov r4, r4", "mov r5, r5", "mov r6, r6", "bx lr"]
        and rewritten_instructions[0]["disasm"] == "movs r0, 0x2a"
        and rewritten_instructions[-1]["disasm"] == "bx lr",
        "one distinct fixed-width NOP substitution": result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_disasm == "nop"
        and records[0].mutated_disasm == "mov r8, r8"
        and original_nop == _NOP
        and rewritten_nop == _MOV_R8
        and records[0].original_bytes == _NOP.hex()
        and records[0].mutated_bytes == _MOV_R8.hex(),
        "only the Thumb NOP encoding changed": changed_offsets == {file_offset, file_offset + 1},
        "Thumb execution state preserved and returned to sentinel for all NZCV states": original_states
        == mutated_states
        and all(state[-1] == _RETURN_SENTINEL for state in original_states),
        "PE headers and size preserved": len(original) == len(mutated) and read_pe_header(target) == header_before,
        "mutated image remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"])
        == ("arm", 16),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_probability_zero_is_full_image_noop(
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
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 0.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(result["candidates_found"] > 0, "probability-zero fixture exposed no substitution candidates")
    expect(not mutation_pass.get_records(), "probability-zero run retained substitution records")
    expect(not write_attempts, f"probability-zero run attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == original, "probability-zero run changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_skips_unsupported_size_rewrite_without_writes(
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

        def unsupported_size_assemble(instruction: str, address: int) -> bytes | None:
            assembly_attempts.append(instruction)
            if instruction == "mov r8, r8":
                return _MOV_R8 + _MOV_R8
            return real_assemble(instruction, address)

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "assemble", unsupported_size_assemble)
        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect("mov r8, r8" in assembly_attempts, f"pinned NOP rewrite was not exercised: {assembly_attempts!r}")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "unsupported-size rewrite retained substitution records")
    expect(not write_attempts, f"unsupported-size rewrite attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == original, "unsupported-size rewrite changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    injected_addresses: list[int] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        original_code = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            offset = address - int(text["vaddr"])
            original_bytes = original_code[offset : offset + len(data)]
            current = binary.read_bytes(address, len(data))
            if data not in (current, original_bytes):
                injected_addresses.append(address)
                expect(len(data) == _INSTRUCTION_BYTES, "expected a fixed-width Thumb instruction write")
                expect(real_write(address, data[:1]), "could not inject a partial Thumb instruction write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected_addresses, "fixture did not exercise a partial Thumb instruction write")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained substitution records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete PE image")


@pytest.mark.integration
def test_pe_arm32_instruction_substitution_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "thumb-substitution-rejection")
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
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": True,
                "seed": 0,
            }
        )
        mutation_pass.bind_runtime(
            validation_manager=RejectEverySubstitution(), session=session, checkpoint_per_mutation=True
        )
        result = mutation_pass.run(binary)
        binary.save()

    expect(validation_calls, "validator did not inspect the Thumb substitution")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained Thumb substitution records")
    expect(target.read_bytes() == original, "validator rejection changed the complete PE image")
