"""Transactional and instruction-state evidence for x86-64 Mach-O expansion."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_64_instruction_expansion.o"
_FIXTURE_SHA256 = "88638a884fead12fb4a2d88d92d417bd98467167f532dffc83401d176b056f1e"
_ARCHITECTURE = ("x86", 64, "MACH064", "x86 64 all")
_FUNCTION_OFFSET = 1
_FUNCTION_SIZE = 25
_FUNCTION_INSTRUCTION_COUNT = 10
_STACK_BASE = 0x3000
_STACK_SIZE = 0x1000
_INITIAL_RSP = 0x3800
_RETURN_ADDRESS = 0x5000
_EFLAGS_AF = 1 << 4
_EFLAGS_DEFINED_FOR_COMPARISON = 0xFFFFFFFFFFFFFFFF ^ _EFLAGS_AF
_INPUT_EAX_VALUES = (0, 1, 0x40000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_INPUT_FLAGS = tuple(
    0x2 | sum(((value >> index) & 1) << bit for index, bit in enumerate((0, 2, 6, 7, 11))) for value in range(32)
)
_GPR_INITIAL_VALUES = (
    (UC_X86_REG_RBX, 0xB6B6B6B6B6B6B6B6),
    (UC_X86_REG_RDX, 0xC7C7C7C7C7C7C7C7),
    (UC_X86_REG_RSI, 0xD8D8D8D8D8D8D8D8),
    (UC_X86_REG_RDI, 0xE9E9E9E9E9E9E9E9),
    (UC_X86_REG_RBP, 0xFAFAFAFAFAFAFAFA),
)
_GPR_OBSERVABLES = (
    UC_X86_REG_RAX,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RDI,
    UC_X86_REG_RBP,
)
_ORIGINAL_INSTRUCTION = bytes.fromhex("d1e0")
_EXPANDED_INSTRUCTION = bytes.fromhex("01c0")
_EXPANSION_SIZE = 2


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    function_address = int(text["vaddr"]) + _FUNCTION_OFFSET
    # radare2 does not reliably discover this object-only fixture's entry point.
    binary.r2.cmd(f"af @ {function_address}")
    binary._functions_cache = None
    functions = binary.get_functions()
    if len(functions) != 1:
        raise AssertionError(f"expected one x86-64 object fixture function, got {functions!r}")
    return text, functions[0]


def _expansion_candidate(binary: Binary, function: dict[str, Any]) -> dict[str, Any]:
    instructions = InstructionExpansionPass._get_instructions(binary, function)
    candidates = [insn for insn in instructions if insn.get("disasm", "").lower() == "shl eax, 1"]
    if len(candidates) != 1:
        raise AssertionError(f"expected exactly one SHL expansion candidate, got {candidates!r}")
    return candidates[0]


def _limit_to_candidate(
    mutation_pass: InstructionExpansionPass,
    candidate: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mutation_pass, "_get_instructions", lambda _binary, _function: [candidate])


def _emulate_body(code: bytes, initial_eax: int, initial_flags: int) -> tuple[Any, ...]:
    base = 0x1000
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_before = bytes((index * 37 + 11) & 0xFF for index in range(_STACK_SIZE))
    emulator.mem_write(_STACK_BASE, stack_before)
    emulator.mem_map(_RETURN_ADDRESS, 0x1000)
    emulator.mem_write(_INITIAL_RSP, _RETURN_ADDRESS.to_bytes(8, "little"))
    emulator.reg_write(UC_X86_REG_RAX, initial_eax)
    emulator.reg_write(UC_X86_REG_RCX, 0)
    for register, value in _GPR_INITIAL_VALUES:
        emulator.reg_write(register, value)
    emulator.reg_write(UC_X86_REG_RSP, _INITIAL_RSP)
    emulator.reg_write(UC_X86_REG_EFLAGS, initial_flags)
    emulator.emu_start(base, _RETURN_ADDRESS)
    return (
        tuple(emulator.reg_read(register) for register in _GPR_OBSERVABLES),
        emulator.reg_read(UC_X86_REG_RSP),
        emulator.reg_read(UC_X86_REG_EIP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _EFLAGS_DEFINED_FOR_COMPARISON,
        hashlib.sha256(bytes(emulator.mem_read(_STACK_BASE, _STACK_SIZE))).digest(),
    )


def _new_pass() -> InstructionExpansionPass:
    return InstructionExpansionPass(
        {"probability": 1.0, "max_expansions_per_function": 1, "max_expansion_size": 4, "seed": 0}
    )


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_preserves_defined_flags_and_branch(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text, function = _prepare_function(binary)
        architecture = _architecture(binary)
        candidate = _expansion_candidate(binary, function)
        expect(candidate["size"] == _EXPANSION_SIZE, f"unexpected expansion width: {candidate!r}")
        mutation_pass = _new_pass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    instruction_file_offset = int(text["paddr"]) + _FUNCTION_OFFSET
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    expected_changed_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _EXPANDED_INSTRUCTION, strict=True))
        if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        rewritten_instruction = reopened.read_bytes(int(text["vaddr"]) + _FUNCTION_OFFSET, 2)
        disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {int(text['vaddr']) + _FUNCTION_OFFSET}")

    original_code = original[instruction_file_offset : int(text["paddr"]) + int(text["size"])]
    mutated_code = mutated[instruction_file_offset : int(text["paddr"]) + int(text["size"])]
    emulation_results = [
        (_emulate_body(original_code, eax, flags), _emulate_body(mutated_code, eax, flags))
        for eax in _INPUT_EAX_VALUES
        for flags in _INPUT_FLAGS
    ]
    checks = {
        "pinned independent x86-64 Mach-O object": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O x86-64 architecture preserved": architecture == reopened_architecture == _ARCHITECTURE,
        "one exact-width expansion recorded": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["total_expansions"] == 1
        and result["size_increase_bytes"] == 0
        and function["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "shl eax, 1"
        and records[0]["mutated_disasm"] == "add eax, eax",
        "exact D1E0 to 01C0 encoding": original[instruction_file_offset : instruction_file_offset + 2]
        == _ORIGINAL_INSTRUCTION
        and rewritten_instruction == _EXPANDED_INSTRUCTION
        and disassembly[0]["disasm"] == "add eax, eax",
        "only the candidate bytes changed": changed_offsets == expected_changed_offsets,
        "Mach-O object size and header preserved": len(original) == len(mutated)
        and original[: int(text["paddr"])] == mutated[: int(text["paddr"])],
        "body still ends in RET": len(disassembly) == _FUNCTION_INSTRUCTION_COUNT
        and disassembly[-1]["disasm"] == "ret",
        "all GPR, stack, PC and defined flags match across 192 states": all(
            before == after and before[0][2] == (2 if before[0][0] == 0 else 1) and before[1] == _INITIAL_RSP + 8
            for before, after in emulation_results
        ),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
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
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(not writes, f"probability=0 attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability=0 changed the complete x86-64 Mach-O object")


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_rejects_unsafe_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _limit_to_candidate(mutation_pass, {**_expansion_candidate(binary, function), "type": "cjmp"}, monkeypatch)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"unsafe candidate attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "unsafe candidate changed the complete object")


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _expansion_candidate(binary, function)
        _limit_to_candidate(mutation_pass, candidate, monkeypatch)
        address = int(candidate["addr"])
        original_instruction = binary.read_bytes(address, int(candidate["size"]))
        write_bytes = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append((write_address, data[:1]))
                expect(write_bytes(write_address, data[:1]), "could not inject partial Mach-O write")
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(address, len(original_instruction)) == original_instruction)
    expect(partial_writes and len(partial_writes[0][1]) == 1, "fixture did not reach a partial replacement write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete object")


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_validation_rejection_restores_full_image(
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
    expect(validations, "expansion did not reach validation rejection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "validation rejection changed the complete object")


@pytest.mark.integration
def test_macho_x86_64_instruction_expansion_validation_exception_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_error = LookupError("synthetic Mach-O x86-64 expansion validation failure")

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _limit_to_candidate(mutation_pass, _expansion_candidate(binary, function), monkeypatch)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {}, validate_mutation=fail_validation
            )
        )
        with pytest.raises(LookupError, match="synthetic Mach-O x86-64 expansion validation failure") as raised:
            mutation_pass.apply(binary)
        binary.save()
    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained mutation records")
    expect(target.read_bytes() == original_image, "validator exception changed the complete object")
