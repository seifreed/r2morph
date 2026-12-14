"""Structural and emulated evidence for ARM-mode Mach-O instruction expansion."""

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
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_instruction_expansion.o"
_FIXTURE_SHA256 = "59eb2ddf61c45cf392a0639964170f918844117f64bfe07e894c98a5c671e1ae"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_FUNCTION_SIZE = 32
_FUNCTION_INSTRUCTION_COUNT = 8
_EXPANDED_INSTRUCTION_OFFSET = 8
_CODE_BASE = 0x1000
_STACK_BASE = 0x4000
_RETURN_SENTINEL = _CODE_BASE + 0x800
_EXPECTED_R0 = 42
_EXPECTED_R1 = 2
_EXPECTED_R2 = 0
_EXPECTED_R3 = 1
_ORIGINAL_INSTRUCTION = bytes.fromhex("8110a0e1")
_EXPANDED_INSTRUCTION = bytes.fromhex("011081e0")
_PARTIAL_WRITE_SIZE = 2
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
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    functions = binary.get_functions()
    if len(functions) != 1:
        raise AssertionError(f"expected one object fixture function, got {functions!r}")
    return text, functions[0]


def _expansion_candidate(binary: Binary, function: dict[str, Any]) -> dict[str, Any]:
    instructions = InstructionExpansionPass._get_instructions(binary, function)
    candidates = [
        instruction for instruction in instructions if instruction.get("disasm", "").lower() == "lsl r1, r1, 1"
    ]
    if len(candidates) != 1:
        raise AssertionError(f"expected exactly one LSL expansion candidate, got {candidates!r}")
    return candidates[0]


def _new_pass() -> InstructionExpansionPass:
    return InstructionExpansionPass(
        {
            "probability": 1.0,
            "max_expansions_per_function": 1,
            "max_expansion_size": 4,
            "seed": 0,
        }
    )


def _limit_to_candidate(
    mutation_pass: InstructionExpansionPass,
    candidate: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mutation_pass, "_get_instructions", lambda _binary, _function: [candidate])


def _emulate_function(code: bytes, nzcv: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL)

    def stop_at_return(uc: Any, address: int, _size: int, _user_data: Any) -> None:
        if address == _RETURN_SENTINEL:
            uc.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, stop_at_return)
    emulator.emu_start(_CODE_BASE, _CODE_BASE + 0x1000, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 1.0,
                "max_expansions_per_function": 1,
                "max_expansion_size": 4,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _EXPANDED_INSTRUCTION_OFFSET
    expected_offsets = {instruction_file_offset, instruction_file_offset + 2, instruction_file_offset + 3}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _EXPANDED_INSTRUCTION_OFFSET, 4)
        reopened_disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address}")
        expanded_disasm = reopened_disassembly[2]["disasm"]

    original_function = original[text_start : text_start + text["size"]]
    mutated_function = mutated[text_start : text_start + text["size"]]
    original_states = {nzcv: _emulate_function(original_function, nzcv) for nzcv in range(16)}
    mutated_states = {nzcv: _emulate_function(mutated_function, nzcv) for nzcv in range(16)}
    checks = {
        "pinned ARMv7 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "single exact-width expansion": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["total_expansions"] == 1
        and result["size_increase_bytes"] == 0
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "lsl r1, r1, 1"
        and records[0]["mutated_disasm"] == "add r1, r1, r1",
        "exact four-byte instruction encoding": original[instruction_file_offset : instruction_file_offset + 4]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _EXPANDED_INSTRUCTION
        and expanded_disasm == "add r1, r1, r1",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn full-function observables preserved for all NZCV states": original_states == mutated_states
        and all(
            state[0:4] == (_EXPECTED_R0, _EXPECTED_R1, _EXPECTED_R2, _EXPECTED_R3)
            and state[-3] == _RETURN_SENTINEL
            and state[-1] == _RETURN_SENTINEL
            and state[-2] == (nzcv << 28) | 0x10
            for nzcv, state in original_states.items()
        ),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _prepare_function(binary)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = InstructionExpansionPass({"probability": 0.0, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O ARM32 expansion records")
    expect(not writes, f"probability=0 attempted Mach-O ARM32 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_rejects_unsafe_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = {**_expansion_candidate(binary, function), "type": "cjmp"}
        _limit_to_candidate(mutation_pass, candidate, monkeypatch)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "unsafe Mach-O ARM32 candidate retained an expansion record")
    expect(not writes, f"unsafe Mach-O ARM32 candidate attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "unsafe Mach-O ARM32 candidate changed the complete object")


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_write: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _expansion_candidate(binary, function)
        _limit_to_candidate(mutation_pass, candidate, monkeypatch)
        address = int(candidate["addr"])
        original_instruction = binary.read_bytes(address, int(candidate["size"]))
        write_bytes = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_write and write_address == address and data != original_instruction:
                partial_write.append((write_address, data[:_PARTIAL_WRITE_SIZE]))
                expect(
                    write_bytes(write_address, data[:_PARTIAL_WRITE_SIZE]),
                    "could not inject partial Mach-O ARM32 write",
                )
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(address, len(original_instruction)) == original_instruction)

    expect(
        partial_write and len(partial_write[0][1]) == _PARTIAL_WRITE_SIZE,
        "test did not inject a partial ARM32 write",
    )
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a Mach-O ARM32 expansion record")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _limit_to_candidate(mutation_pass, _expansion_candidate(binary, function), monkeypatch)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O ARM32 expansion did not reach validator rejection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained a Mach-O ARM32 expansion record")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete Mach-O ARM32 object")


@pytest.mark.integration
def test_macho_arm32_instruction_expansion_validation_exception_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_error = LookupError("synthetic Mach-O ARM32 expansion validation failure")

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _limit_to_candidate(mutation_pass, _expansion_candidate(binary, function), monkeypatch)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(LookupError, match="synthetic Mach-O ARM32 expansion validation failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained a Mach-O ARM32 expansion record")
    expect(target.read_bytes() == original_image, "validator exception changed the complete Mach-O ARM32 object")
