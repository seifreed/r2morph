"""Emulated evidence for instruction substitution in Mach-O ARMv7 objects."""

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
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_nop_insertion.o"
_FIXTURE_SHA256 = "46edae1dea7de3c3dfe5c6dd72de1110fe8dff94e5db6cd441ae213c6a0993d0"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_EXPECTED_CANDIDATES = 2
_ORIGINAL_INSTRUCTION = bytes.fromhex("0220a0e1")
_MUTATED_INSTRUCTION = bytes.fromhex("0020c2e3")
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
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
    stop = _CODE_BASE + 0x800
    emulator.reg_write(UC_ARM_REG_LR, stop)

    def stop_at_return(uc: Any, address: int, _size: int, _user_data: Any) -> None:
        if address == stop:
            uc.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, stop_at_return)
    emulator.emu_start(_CODE_BASE, _CODE_BASE + 0x1000, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_macho_arm32_instruction_substitution_mutates_one_object_instruction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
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
        text_before = original[text_start : text_start + text["size"]]
        semantic_before = {nzcv: _emulate_function(text_before, nzcv) for nzcv in range(16)}
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": False,
                "seed": 0,
            }
        )
        monkeypatch.setattr(
            "r2morph.mutations.instruction_substitution.random.choice",
            lambda equivalents: "bic r2, r2, #0" if "bic r2, r2, #0" in equivalents else equivalents[0],
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    semantic_after = {nzcv: _emulate_function(text_after, nzcv) for nzcv in range(16)}
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_offset = text_start + 4
    expected_offsets = {instruction_offset, instruction_offset + 2, instruction_offset + 3}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + 4, 4)

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O ARMv7 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one distinct instruction substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["candidates_found"] == _EXPECTED_CANDIDATES
        and len(records) == 1
        and records[0]["mutated_disasm"] == "bic r2, r2, #0",
        "same-width identity instruction": original[instruction_offset : instruction_offset + 4]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _MUTATED_INSTRUCTION,
        "only the selected instruction encoding changed": changed_offsets == expected_offsets,
        "Unicorn observables preserved across NZCV states": semantic_after == semantic_before,
        "Unicorn returned through LR sentinel for all NZCV states": all(
            state[-3] == _CODE_BASE + 0x800 and state[-1] == _CODE_BASE + 0x800 for state in semantic_before.values()
        ),
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
    }
    expect(all(checks.values()), checks)


def _prepare_function(binary: Binary) -> tuple[int, dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    text_address = int(text["vaddr"])
    binary.r2.cmd(f"af @ {text_address}")
    binary._functions_cache = None
    function = next(function for function in binary.get_functions() if function["addr"] == text_address)
    return text_address, function


def _single_substitution_candidate(
    mutation_pass: InstructionSubstitutionPass,
    binary: Binary,
    function: dict[str, Any],
    address: int,
) -> None:
    selected = mutation_pass._select_candidates(binary, [function], "arm")
    candidates = [candidate for _, items in selected for candidate in items if candidate.get("addr") == address]
    expect(len(candidates) == 1, f"fixture did not expose exactly one candidate at 0x{address:x}: {selected!r}")
    mutation_pass._select_candidates = lambda _binary, _functions, _arch: [(function, candidates)]  # type: ignore[method-assign]


@pytest.mark.integration
def test_macho_arm32_instruction_substitution_probability_zero_preserves_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _text_address, _function = _prepare_function(binary)
        write_bytes = binary.write_bytes
        monkeypatch.setattr(
            binary,
            "write_bytes",
            lambda address, data: writes.append((address, bytes(data))) or write_bytes(address, data),
        )
        mutation_pass = InstructionSubstitutionPass(
            {"probability": 0.0, "force_different": True, "strict_size": True, "seed": 0}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 mutated Mach-O ARM32 instructions: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O ARM32 substitution records")
    expect(not writes, f"probability=0 attempted Mach-O ARM32 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm32_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, bytes]] = []
    mutation_pass = InstructionSubstitutionPass(
        {"probability": 1.0, "force_different": True, "strict_size": True, "seed": 0}
    )

    with Binary(target, writable=True) as binary:
        text_address, function = _prepare_function(binary)
        instruction_address = text_address + 4
        _single_substitution_candidate(mutation_pass, binary, function, instruction_address)
        original_instruction = binary.read_bytes(instruction_address, 4)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not partial_writes and address == instruction_address and data != original_instruction:
                partial_writes.append((address, bytes(data)))
                expect(write_bytes(address, data[:1]), "could not inject a partial Mach-O ARM32 substitution write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "Mach-O ARM32 substitution did not attempt the expected instruction write")
    expect(result["mutations_applied"] == 0, f"partial substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial substitution rollback retained mutation records")
    expect(target.read_bytes() == original_image, "partial substitution changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_instruction_substitution_validation_rejection_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = MorphSession(tmp_path / "macho-arm32-instruction-substitution-validation")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = InstructionSubstitutionPass(
        {"probability": 1.0, "force_different": True, "strict_size": True, "seed": 0}
    )

    with Binary(working_path, writable=True) as binary:
        text_address, function = _prepare_function(binary)
        _single_substitution_candidate(mutation_pass, binary, function, text_address + 4)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O ARM32 instruction substitution did not reach validator rejection")
    expect(
        all(record["original_bytes"] != record["mutated_bytes"] for record in validations),
        "validator did not inspect changed instruction bytes",
    )
    expect(result["mutations_applied"] == 0, f"rejected substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained substitution records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O image")
    expect(session.cleanup(), "Mach-O ARM32 instruction-substitution session cleanup failed")


@pytest.mark.integration
def test_macho_arm32_instruction_substitution_validation_exception_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = MorphSession(tmp_path / "macho-arm32-instruction-substitution-validation-exception")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validation_error = LookupError("synthetic Mach-O ARM32 substitution validation failure")
    mutation_pass = InstructionSubstitutionPass(
        {"probability": 1.0, "force_different": True, "strict_size": True, "seed": 0}
    )

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    with Binary(working_path, writable=True) as binary:
        text_address, function = _prepare_function(binary)
        _single_substitution_candidate(mutation_pass, binary, function, text_address + 4)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(LookupError, match="synthetic Mach-O ARM32 substitution validation failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained substitution records")
    expect(working_path.read_bytes() == original_image, "validator exception changed the full Mach-O image")
    expect(session.cleanup(), "Mach-O ARM32 instruction-substitution exception session cleanup failed")
