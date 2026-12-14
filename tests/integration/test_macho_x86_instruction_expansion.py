"""Structural and emulated evidence for i386 Mach-O instruction expansion."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_instruction_expansion.o"
_FIXTURE_SHA256 = "110d07fb996ec3fb698d4bd387c5677e3c20d36163c1eb515462172c65a51d5c"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_MINIMUM_FUNCTION_SIZE = 20
_FUNCTION_SIZE = 25
_FUNCTION_INSTRUCTION_COUNT = 10
_FUNCTION_OFFSET = 1
_EXPANDED_INSTRUCTION_OFFSET = _FUNCTION_OFFSET
_INPUT_EAX_VALUES = (0, 1, 0x40000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_INPUT_FLAGS = tuple(
    0x2 | sum(((value >> index) & 1) << bit for index, bit in enumerate((0, 2, 6, 7, 11))) for value in range(32)
)
_INITIAL_ESP = 0x3800
_STACK_BASE = 0x3000
_STACK_SIZE = 0x1000
_RETURN_ADDRESS = 0x4000
_EFLAGS_AF = 1 << 4
_EFLAGS_DEFINED_FOR_COMPARISON = 0xFFFFFFFF ^ _EFLAGS_AF
_GPR_INITIAL_VALUES = (
    (UC_X86_REG_EBX, 0xB6B6B6B6),
    (UC_X86_REG_EDX, 0xC7C7C7C7),
    (UC_X86_REG_ESI, 0xD8D8D8D8),
    (UC_X86_REG_EDI, 0xE9E9E9E9),
    (UC_X86_REG_EBP, 0xFAFAFAFA),
)
_GPR_OBSERVABLES = (
    UC_X86_REG_EAX,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_ESI,
    UC_X86_REG_EDI,
    UC_X86_REG_EBP,
)
_ORIGINAL_INSTRUCTION = bytes.fromhex("d1e0")
_EXPANDED_INSTRUCTION = bytes.fromhex("01c0")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    function_address = int(text["vaddr"]) + _FUNCTION_OFFSET
    # radare2 does not discover this object-only fixture function reliably.
    binary.r2.cmd(f"af @ {function_address}")
    binary._functions_cache = None
    functions = binary.get_functions()
    if len(functions) != 1:
        raise AssertionError(f"expected one object fixture function, got {functions!r}")
    return text, functions[0]


def _expansion_candidate(binary: Binary, function: dict[str, Any]) -> dict[str, Any]:
    instructions = InstructionExpansionPass._get_instructions(binary, function)
    candidates = [instruction for instruction in instructions if instruction.get("disasm", "").lower() == "shl eax, 1"]
    if len(candidates) != 1:
        raise AssertionError(f"expected exactly one SHL expansion candidate, got {candidates!r}")
    return candidates[0]


def _limit_to_candidate(
    mutation_pass: InstructionExpansionPass,
    candidate: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mutation_pass, "_get_instructions", lambda _binary, _function: [candidate])


def _emulate_body(code: bytes, initial_eax: int, initial_flags: int = 0x2) -> tuple[Any, ...]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_before = bytes((index * 37 + 11) & 0xFF for index in range(_STACK_SIZE))
    emulator.mem_write(_STACK_BASE, stack_before)
    emulator.mem_map(_RETURN_ADDRESS, 0x1000)
    emulator.mem_write(_INITIAL_ESP, _RETURN_ADDRESS.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, initial_eax)
    emulator.reg_write(UC_X86_REG_ECX, 0)
    for register, value in _GPR_INITIAL_VALUES:
        emulator.reg_write(register, value)
    emulator.reg_write(UC_X86_REG_ESP, _INITIAL_ESP)
    emulator.reg_write(UC_X86_REG_EFLAGS, initial_flags)
    # Execute through RET with a mapped return sentinel. This checks the branch,
    # return address, stack pointer, and stack bytes without a native i386 runtime.
    emulator.emu_start(base, _RETURN_ADDRESS)
    return (
        tuple(emulator.reg_read(register) for register in _GPR_OBSERVABLES),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EIP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _EFLAGS_DEFINED_FOR_COMPARISON,
        bytes(emulator.mem_read(_STACK_BASE, _STACK_SIZE)),
    )


@pytest.mark.integration
def test_macho_x86_instruction_expansion_preserves_defined_flags_and_branch(
    tmp_path: Path,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover this object-only fixture function reliably.
        function_address = text_address + _FUNCTION_OFFSET
        binary.r2.cmd(f"af @ {function_address}")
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
    instruction_file_offset = text_start + _EXPANDED_INSTRUCTION_OFFSET
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_changed_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _EXPANDED_INSTRUCTION, strict=True))
        if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        rewritten_instruction = reopened.read_bytes(text_address + _EXPANDED_INSTRUCTION_OFFSET, 2)
        disassembly = reopened.r2.cmdj(f"pdj {_FUNCTION_INSTRUCTION_COUNT} @ {text_address + _FUNCTION_OFFSET}")
        expanded_disasm = disassembly[0]["disasm"]

    original_code = original[text_start + _FUNCTION_OFFSET : text_start + text["size"]]
    mutated_code = mutated[text_start + _FUNCTION_OFFSET : text_start + text["size"]]
    emulation_results = [
        (
            _emulate_body(original_code, initial_eax, initial_flags),
            _emulate_body(mutated_code, initial_eax, initial_flags),
        )
        for initial_eax in _INPUT_EAX_VALUES
        for initial_flags in _INPUT_FLAGS
    ]
    checks = {
        "pinned i386 Mach-O object fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 architecture preserved": architecture == reopened_architecture == _ARCHITECTURE,
        "single exact-width instruction expansion": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["total_expansions"] == 1
        and result["size_increase_bytes"] == 0
        and len(functions) == 1
        and _FUNCTION_SIZE >= _MINIMUM_FUNCTION_SIZE
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "shl eax, 1"
        and records[0]["mutated_disasm"] == "add eax, eax",
        "exact two-byte D1E0 to 01C0 encoding": original[instruction_file_offset : instruction_file_offset + 2]
        == _ORIGINAL_INSTRUCTION
        and rewritten_instruction == _EXPANDED_INSTRUCTION
        and expanded_disasm == "add eax, eax",
        "only the candidate instruction bytes changed": changed_offsets == expected_changed_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated)
        and original[:text_start] == mutated[:text_start],
        "object reopens and retains function body": len(disassembly) >= _FUNCTION_INSTRUCTION_COUNT
        and disassembly[-1]["disasm"] == "ret",
        "Unicorn preserves full GPR/stack/PC state and defined flags across 192 states": all(
            before == after
            and before[0][2] == (2 if before[0][0] == 0 else 1)
            and before[1] == _INITIAL_ESP + 4
            and before[2] == _RETURN_ADDRESS
            for before, after in emulation_results
        ),
    }
    # AF is deliberately excluded: SHL leaves it undefined, so requiring it to
    # match ADD would assert a behavior the x86 architecture does not guarantee.
    expect(all(checks.values()), {**checks, "emulation_results": emulation_results})


def _new_pass() -> InstructionExpansionPass:
    return InstructionExpansionPass(
        {
            "probability": 1.0,
            "max_expansions_per_function": 1,
            "max_expansion_size": 4,
            "seed": 0,
        }
    )


@pytest.mark.integration
def test_macho_x86_instruction_expansion_probability_zero_is_full_image_noop(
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
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O i386 expansion records")
    expect(not writes, f"probability=0 attempted Mach-O i386 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_instruction_expansion_rejects_unsafe_candidate_without_writes(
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
    expect(not mutation_pass.get_records(), "unsafe Mach-O i386 candidate retained an expansion record")
    expect(not writes, f"unsafe Mach-O i386 candidate attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "unsafe Mach-O i386 candidate changed the complete object")


@pytest.mark.integration
def test_macho_x86_instruction_expansion_partial_write_restores_full_image(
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
                partial_write.append((write_address, data[:1]))
                expect(write_bytes(write_address, data[:1]), "could not inject partial Mach-O i386 write")
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(address, len(original_instruction)) == original_instruction)

    expect(
        partial_write and len(partial_write[0][1]) == 1, "test did not write partial replacement bytes before rollback"
    )
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a Mach-O i386 expansion record")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_instruction_expansion_validation_rejection_restores_full_image(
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

    expect(validations, "Mach-O i386 expansion did not reach validator rejection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained a Mach-O i386 expansion record")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_instruction_expansion_validation_exception_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_error = LookupError("synthetic Mach-O i386 expansion validation failure")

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
        with pytest.raises(LookupError, match="synthetic Mach-O i386 expansion validation failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained a Mach-O i386 expansion record")
    expect(target.read_bytes() == original_image, "validator exception changed the complete Mach-O i386 object")
