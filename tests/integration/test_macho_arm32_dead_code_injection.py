"""Bounded structural and emulated evidence for ARM32 dead-code replacement."""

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
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_dead_code_injection.o"
_FIXTURE_SHA256 = "387e460b666072bfadafc616523d8b7cfa4225270625ce805b46b56154797b40"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_FUNCTION_SIZE = 28
_FUNCTION_INSTRUCTION_COUNT = 7
_EXECUTED_INSTRUCTION_COUNT = 6  # Stop before bx lr; this is not a native return test.
_NOP_OFFSET = 4
_INITIAL_CPSR = 0xA0000010
_ORIGINAL_NOP = bytes.fromhex("00f020e3")
_REPLACEMENT_SELF_MOV = bytes.fromhex("0550a0e1")
_STACK_BASE = 0x4000
_STACK_SIZE = 0x1000
_STACK_OFFSET = 0x800
_RETURN_SENTINEL = 0x1800
_REGISTER_IDS = tuple(getattr(unicorn.arm_const, f"UC_ARM_REG_R{index}") for index in range(13))
_FLAG_COMBINATIONS = tuple(value << 28 for value in range(16))


def _new_dead_code_pass(*, probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass(
        {
            "probability": probability,
            "max_injections_per_function": 1,
            "min_padding_size": 4,
            "code_complexity": "medium",
            "seed": 0,
        }
    )


def _analyze_function(binary: Binary) -> dict[str, Any]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    # radare2 does not discover functions in this object without a symbol table.
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    return text


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _emulate_function_body(
    code: bytes,
    *,
    initial_cpsr: int = _INITIAL_CPSR,
    initial_registers: tuple[int, ...] | None = None,
) -> tuple[Any, ...]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    stack_before = bytes((index * 29 + 7) & 0xFF for index in range(_STACK_SIZE))
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    emulator.mem_write(_STACK_BASE, stack_before)
    registers = initial_registers or (0,) * len(_REGISTER_IDS)
    for register, value in zip(_REGISTER_IDS, registers, strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_CPSR, initial_cpsr | 0x10)
    stack_pointer = _STACK_BASE + _STACK_OFFSET
    emulator.reg_write(UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL)
    emulator.emu_start(base, base + 0x800, count=_EXECUTED_INSTRUCTION_COUNT)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTER_IDS),
        emulator.reg_read(UC_ARM_REG_SP),
        emulator.reg_read(UC_ARM_REG_LR),
        emulator.reg_read(UC_ARM_REG_PC),
        emulator.reg_read(UC_ARM_REG_CPSR),
        bytes(emulator.mem_read(_STACK_BASE, _STACK_SIZE)),
    )


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_replaces_one_nop_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = _analyze_function(binary)
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        functions = binary.get_functions()
        mutation_pass = _new_dead_code_pass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _NOP_OFFSET
    expected_offsets = set(range(instruction_file_offset, instruction_file_offset + len(_ORIGINAL_NOP)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _NOP_OFFSET, 4)
        reopened_disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address}")
        replacement_disasm = reopened_disassembly[1]["disasm"]

    original_function = original[text_start : text_start + text["size"]]
    mutated_function = mutated[text_start : text_start + text["size"]]
    initial_registers = tuple((index * 0x1020304 + 0x10203) & 0xFFFFFFFF for index in range(13))
    state_cases = tuple(
        (
            flags | 0x10,
            tuple((value + index * 0x01010101) & 0xFFFFFFFF for index, value in enumerate(initial_registers)),
        )
        for flags in _FLAG_COMBINATIONS
    ) + tuple((flags | 0x10, (0,) * 13) for flags in _FLAG_COMBINATIONS)
    before_states = tuple(
        _emulate_function_body(original_function, initial_cpsr=flags, initial_registers=registers)
        for flags, registers in state_cases
    )
    after_states = tuple(
        _emulate_function_body(mutated_function, initial_cpsr=flags, initial_registers=registers)
        for flags, registers in state_cases
    )
    expected_states = tuple(
        (
            (42, 3, 0, *registers[3:]),
            _STACK_BASE + _STACK_OFFSET,
            _RETURN_SENTINEL,
            0x1000 + _EXECUTED_INSTRUCTION_COUNT * 4,
            flags,
            bytes((index * 29 + 7) & 0xFF for index in range(_STACK_SIZE)),
        )
        for flags, registers in state_cases
    )
    checks = {
        "pinned ARMv7 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one exact-size dead-code replacement": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["injection_points_found"] == 1
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["start_address"] == text_address + _NOP_OFFSET
        and records[0]["original_bytes"] == _ORIGINAL_NOP.hex()
        and records[0]["mutated_bytes"] == _REPLACEMENT_SELF_MOV.hex()
        and records[0]["metadata"]["injection_point_type"] == "padding"
        and records[0]["metadata"]["available_size"] == len(_ORIGINAL_NOP),
        "exact four-byte NOP replacement": original[
            instruction_file_offset : instruction_file_offset + len(_ORIGINAL_NOP)
        ]
        == _ORIGINAL_NOP
        and mutated_instruction == _REPLACEMENT_SELF_MOV
        and replacement_disasm == "mov r5, r5",
        "only the candidate NOP changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn full state preserved across N/Z/C/V and register patterns": before_states == after_states
        and before_states == expected_states,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _analyze_function(binary)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _new_dead_code_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O ARM32 dead-code records")
    expect(not writes, f"probability=0 attempted Mach-O ARM32 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O ARM32 image")


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_rejects_non_nop_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    image = bytearray(target.read_bytes())
    with Binary(target) as binary:
        text = _analyze_function(binary)
    instruction_offset = int(text["paddr"]) + _NOP_OFFSET
    image[instruction_offset : instruction_offset + len(_ORIGINAL_NOP)] = _REPLACEMENT_SELF_MOV
    target.write_bytes(image)
    unsupported_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _analyze_function(binary)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _new_dead_code_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(result["injection_points_found"] == 0, result)
    expect(not mutation_pass.get_records(), "non-NOP candidate retained dead-code records")
    expect(not writes, f"non-NOP candidate attempted writes: {writes!r}")
    expect(target.read_bytes() == unsupported_image, "non-NOP candidate changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_write = False
    mutation_pass = _new_dead_code_pass()

    with Binary(target, writable=True) as binary:
        text = _analyze_function(binary)
        candidate_address = int(text["vaddr"]) + _NOP_OFFSET
        original_bytes = binary.read_bytes(candidate_address, len(_ORIGINAL_NOP))
        write_bytes = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write
            if address == candidate_address and data != original_bytes and not partial_write:
                partial_write = True
                expect(write_bytes(address, data[:2]), "could not inject partial Mach-O ARM32 write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(candidate_address, len(original_bytes)) == original_bytes)

    expect(partial_write, "partial-write test did not alter candidate bytes before rollback")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained dead-code records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_records: list[dict[str, Any]] = []
    mutation_pass = _new_dead_code_pass()

    with Binary(target, writable=True) as binary:
        _analyze_function(binary)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_records.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_records, "dead-code mutation did not reach validator rejection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained dead-code records")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_dead_code_injection_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_error = RuntimeError("synthetic Mach-O ARM32 dead-code validator failure")

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    mutation_pass = _new_dead_code_pass()
    with Binary(target, writable=True) as binary:
        _analyze_function(binary)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {}, validate_mutation=fail_validation
            )
        )
        with pytest.raises(RuntimeError, match="synthetic Mach-O ARM32 dead-code validator failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained dead-code records")
    expect(target.read_bytes() == original_image, "validator exception changed the complete Mach-O image")
