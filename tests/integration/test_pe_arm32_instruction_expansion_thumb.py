"""Bounded structural and emulated evidence for a PE ARMNT Thumb-2 rewrite."""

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
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
)

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_instruction_expansion_thumb.exe"
_FIXTURE_SHA256 = "ff45c3a48c242d98e09c73eed278956b5a7da4afc1a1b1098f7defb0f62dc9f6"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_SIZE = 20
_EXECUTED_INSTRUCTION_COUNT = 8  # Stop before bx lr; this is not a native return test.
_INSTRUCTION_OFFSET = 4
_ORIGINAL_INSTRUCTION = bytes.fromhex("4fea4101")
_REWRITTEN_INSTRUCTION = bytes.fromhex("01eb0101")
_INITIAL_FLAG_SETS = (0x00000000, 0x10000000, 0x20000000, 0x30000000)
_ARITHMETIC_FLAG_MASK = 0xF0000000
_PARTIAL_WRITE_SIZE = 2
_WRITE_ATTEMPTS_FOR_ROLLBACK = 2


def _emulate_function_body(code: bytes, initial_flags: int) -> tuple[int, ...]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_ARM_REG_CPSR, initial_flags | 0x30)
    emulator.emu_start(base | 1, base + len(code), count=_EXECUTED_INSTRUCTION_COUNT)
    return (
        emulator.reg_read(UC_ARM_REG_R0),
        emulator.reg_read(UC_ARM_REG_R1),
        emulator.reg_read(UC_ARM_REG_R2),
        emulator.reg_read(UC_ARM_REG_R3),
        emulator.reg_read(UC_ARM_REG_R4),
        emulator.reg_read(UC_ARM_REG_R5),
        emulator.reg_read(UC_ARM_REG_R6),
        emulator.reg_read(UC_ARM_REG_CPSR),
    )


def _emulate_shift_rewrite(instruction: bytes, value: int, initial_flags: int) -> tuple[int, int]:
    """Run the candidate Thumb instruction alone with controlled input state."""
    base = 0x2000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, instruction)
    emulator.reg_write(UC_ARM_REG_R1, value)
    emulator.reg_write(UC_ARM_REG_CPSR, initial_flags | 0x30)
    emulator.emu_start(base | 1, base + len(instruction), count=1)
    return emulator.reg_read(UC_ARM_REG_R1), emulator.reg_read(UC_ARM_REG_CPSR)


class _ValidationManager:
    def __init__(self, *, passed: bool | None = None, error: Exception | None = None) -> None:
        self.passed = passed
        self.error = error
        self.calls = 0

    def capture_structural_baseline(self, _binary: Any, _function_address: int) -> dict[str, Any]:
        return {}

    def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> Any:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return SimpleNamespace(passed=self.passed)


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes]:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    return target, target.read_bytes()


def _candidate_instruction(address: int, *, instruction_type: str = "mov") -> dict[str, Any]:
    return {
        "addr": address + _INSTRUCTION_OFFSET,
        "size": len(_ORIGINAL_INSTRUCTION),
        "disasm": "lsl.w r1, r1, 1",
        "type": instruction_type,
    }


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_preserves_thumb2_registers_and_flags(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        functions = binary.get_functions()
        function = next(function for function in functions if int(function["addr"]) == entry)
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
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
        mutated_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        binary.save()

    mutated = target.read_bytes()
    instruction_file_offset = int(text["paddr"]) + _INSTRUCTION_OFFSET
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _REWRITTEN_INSTRUCTION, strict=True))
        if before != after
    }
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_instruction = reopened.read_bytes(entry + _INSTRUCTION_OFFSET, len(_REWRITTEN_INSTRUCTION))
        reopened_function = next(function for function in reopened.get_functions() if int(function["addr"]) == entry)
        persisted_code = reopened.read_bytes(entry, _FUNCTION_SIZE)
        rewritten_disassembly = reopened.r2.cmdj(f"pdj 3 @ {entry + _INSTRUCTION_OFFSET}")[0]["disasm"]

    original_states = tuple(_emulate_function_body(original_code, flags) for flags in _INITIAL_FLAG_SETS)
    mutated_states = tuple(_emulate_function_body(mutated_code, flags) for flags in _INITIAL_FLAG_SETS)
    checks = {
        "pinned ARMNT Thumb-2 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT Thumb target": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32")
        and (reopened_architecture["arch"], reopened_architecture["bits"], reopened_architecture["format"])
        == ("arm", 16, "PE32"),
        "minimum-size entry function": function["size"] == reopened_function["size"] == _FUNCTION_SIZE,
        "one same-width non-S rewrite": result["mutations_applied"] == 1
        and result["size_increase_bytes"] == 0
        and len(records) == 1
        and records[0]["original_disasm"] == "lsl.w r1, r1, 1"
        and records[0]["mutated_disasm"] == "add.w r1, r1, r1",
        "exact four-byte encodings persisted": original_code[_INSTRUCTION_OFFSET : _INSTRUCTION_OFFSET + 4]
        == _ORIGINAL_INSTRUCTION
        and persisted_instruction == _REWRITTEN_INSTRUCTION
        and rewritten_disassembly == "add.w r1, r1, r1",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "PE header and file size preserved": read_pe_header(target) == header_before and len(mutated) == len(original),
        "Unicorn registers and CPSR preserved": original_states == mutated_states
        and all(state[:-1] == (42, 2, 0, 0, 0, 0, 0) for state in original_states)
        and all(
            state[-1] & 0xF0000030 == (initial_flags & 0x30000000) | 0x30
            for state, initial_flags in zip(original_states, _INITIAL_FLAG_SETS, strict=True)
        )
        and persisted_code == mutated_code,
    }
    expect(
        all(checks.values()),
        checks | {"actual changed offsets": sorted(changed_offsets), "expected offsets": sorted(expected_offsets)},
    )


@pytest.mark.integration
@pytest.mark.parametrize("value", (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF))
@pytest.mark.parametrize("flags", _INITIAL_FLAG_SETS)
def test_pe_arm32_thumb_shift_rewrite_matches_across_register_values_and_flags(value: int, flags: int) -> None:
    original_value, original_cpsr = _emulate_shift_rewrite(_ORIGINAL_INSTRUCTION, value, flags)
    rewritten_value, rewritten_cpsr = _emulate_shift_rewrite(_REWRITTEN_INSTRUCTION, value, flags)

    expect(
        original_value == rewritten_value == (value << 1) & 0xFFFFFFFF
        and original_cpsr & _ARITHMETIC_FLAG_MASK == flags & _ARITHMETIC_FLAG_MASK
        and rewritten_cpsr & _ARITHMETIC_FLAG_MASK == flags & _ARITHMETIC_FLAG_MASK,
        {
            "input value": hex(value),
            "initial flags": hex(flags),
            "original result": hex(original_value),
            "rewritten result": hex(rewritten_value),
            "original flags": hex(original_cpsr & _ARITHMETIC_FLAG_MASK),
            "rewritten flags": hex(rewritten_cpsr & _ARITHMETIC_FLAG_MASK),
        },
    )


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = InstructionExpansionPass({"probability": 0.0, "max_expansions_per_function": 1, "seed": 0})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 0 and mutation_pass.get_records() == [], result)
        binary.save()

    expect(target.read_bytes() == original, "probability-zero run changed the fixture image")


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_rejects_control_flow_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "max_expansions_per_function": 1, "seed": 0})
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        candidate = _candidate_instruction(entry, instruction_type="cjmp")
        monkeypatch.setattr(
            mutation_pass,
            "_get_instructions",
            lambda _binary, function: [candidate] if int(function["addr"]) == entry else [],
        )
        original_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        result = mutation_pass.apply(binary)
        binary.save()

        expect(
            result["mutations_applied"] == 0 and mutation_pass.get_records() == [] and writes == [],
            {"result": result, "writes": writes},
        )

    expect(target.read_bytes() == original, "unsafe control-flow candidate changed the fixture image")


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_rolls_back_after_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "max_expansions_per_function": 1, "seed": 0})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        candidate = _candidate_instruction(entry)
        writes: list[tuple[int, bytes]] = []
        nop_fill_calls: list[tuple[int, int]] = []
        original_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return original_write(address, data)

        def reject_nop_fill(address: int, size: int) -> bool:
            nop_fill_calls.append((address, size))
            return False

        monkeypatch.setattr(
            mutation_pass,
            "_get_instructions",
            lambda _binary, function: [candidate] if int(function["addr"]) == entry else [],
        )
        monkeypatch.setattr(
            mutation_pass,
            "_choose_expansion",
            lambda _instruction, _arch, _size, **_kwargs: [("movs", "reg", "reg")],
        )
        monkeypatch.setattr(binary, "write_bytes", track_write)
        monkeypatch.setattr(binary, "nop_fill", reject_nop_fill)

        result = mutation_pass.apply(binary)
        expect(
            result["mutations_applied"] == 0
            and mutation_pass.get_records() == []
            and len(writes) == _WRITE_ATTEMPTS_FOR_ROLLBACK
            and writes[0][1] != original_code[_INSTRUCTION_OFFSET : _INSTRUCTION_OFFSET + len(writes[0][1])]
            and writes[1][1] == original_code[_INSTRUCTION_OFFSET : _INSTRUCTION_OFFSET + len(writes[1][1])]
            and len(nop_fill_calls) == 1
            and nop_fill_calls[0][1] == _PARTIAL_WRITE_SIZE
            and binary.read_bytes(entry, _FUNCTION_SIZE) == original_code,
            {"result": result, "writes": writes, "nop fill calls": nop_fill_calls},
        )
        binary.save()

    expect(target.read_bytes() == original, "partial-write rollback changed the fixture image")


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_validation_rejection_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "max_expansions_per_function": 1, "seed": 0})
    mutation_pass._validation_manager = _ValidationManager(passed=False)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        monkeypatch.setattr(
            mutation_pass,
            "_get_instructions",
            lambda _binary, function: [_candidate_instruction(entry)] if int(function["addr"]) == entry else [],
        )

        result = mutation_pass.apply(binary)
        expect(
            result["mutations_applied"] == 0
            and mutation_pass._validation_manager.calls == 1
            and mutation_pass.get_records() == []
            and binary.read_bytes(entry, _FUNCTION_SIZE) == original_code,
            {"result": result, "validator calls": mutation_pass._validation_manager.calls},
        )
        binary.save()

    expect(target.read_bytes() == original, "validation rejection rollback changed the fixture image")


@pytest.mark.integration
def test_pe_arm32_instruction_expansion_validation_exception_rolls_back_and_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    validation_error = LookupError("synthetic validation failure")
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "max_expansions_per_function": 1, "seed": 0})
    mutation_pass._validation_manager = _ValidationManager(error=validation_error)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        monkeypatch.setattr(
            mutation_pass,
            "_get_instructions",
            lambda _binary, function: [_candidate_instruction(entry)] if int(function["addr"]) == entry else [],
        )

        with pytest.raises(LookupError, match="synthetic validation failure") as raised:
            mutation_pass.apply(binary)
        expect(
            raised.value is validation_error
            and mutation_pass._validation_manager.calls == 1
            and mutation_pass.get_records() == []
            and binary.read_bytes(entry, _FUNCTION_SIZE) == original_code,
            {
                "same error propagated": raised.value is validation_error,
                "validator calls": mutation_pass._validation_manager.calls,
            },
        )
        binary.save()

    expect(target.read_bytes() == original, "validation exception rollback changed the fixture image")
