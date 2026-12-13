"""Emulated evidence for NOP insertion in 32-bit Mach-O objects."""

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
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_nop_insertion.o"
_FIXTURE_SHA256 = "46edae1dea7de3c3dfe5c6dd72de1110fe8dff94e5db6cd441ae213c6a0993d0"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7")
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_STACK_SENTINEL = bytes(range(64))
_A32_NOP = bytes.fromhex("00f020e3")
_A32_INSTRUCTION_SIZE = 4
_READS_THROUGH_FAILED_READBACK = 2
_READS_REQUIRED_TO_VERIFY_RESTORE = 3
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


def _emulate_function(code: bytes, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, 0x1000)
    stack_start = _STACK_BASE + 0x700
    emulator.mem_write(stack_start, _STACK_SENTINEL)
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
    return (
        *(emulator.reg_read(register) for register in _REGISTERS),
        bytes(emulator.mem_read(stack_start, len(_STACK_SENTINEL))),
    )


def _prepare_object_function(binary: Binary) -> dict[str, Any]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    # Mach-O object symbols are not exposed as functions by radare2's `aa`.
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    return text


@pytest.mark.integration
def test_macho_arm32_nop_insertion_mutates_object_code_without_changing_layout(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text = _prepare_object_function(binary)
        text_start = text["paddr"]
        text_address = text["vaddr"]
        text_before = original[text_start : text_start + text["size"]]
        semantic_before = {nzcv: _emulate_function(text_before, nzcv) for nzcv in range(16)}
        architecture = _architecture(binary)
        file_type = binary.r2.cmdj("ij")["core"]["type"]
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        mutations = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    semantic_after = {nzcv: _emulate_function(text_after, nzcv) for nzcv in range(16)}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    expected_changed_file_offsets = {
        text_start + record["start_address"] - text_address + offset
        for record in mutations
        for offset in record["changed_byte_offsets"]
    }
    actual_changed_file_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }

    expect(
        hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256
        and architecture == _ARCHITECTURE
        and file_type == "Relocatable object"
        and result["mutations_applied"] == 1
        and len(mutations) == 1
        and mutations[0]["mutation_kind"] == "nop_insertion"
        and text_address <= mutations[0]["start_address"] < text_address + text["size"]
        and text_after != text_before
        and semantic_after == semantic_before
        and actual_changed_file_offsets == expected_changed_file_offsets
        and all(
            mutated[
                text_start
                + record["start_address"]
                - text_address : text_start
                + record["start_address"]
                - text_address
                + len(bytes.fromhex(record["mutated_bytes"]))
            ]
            == bytes.fromhex(record["mutated_bytes"])
            for record in mutations
        )
        and all(
            state[_REGISTERS.index(UC_ARM_REG_LR)] == _CODE_BASE + 0x800
            and state[_REGISTERS.index(UC_ARM_REG_PC)] == _CODE_BASE + 0x800
            and state[-1] == _STACK_SENTINEL
            for state in semantic_before.values()
        )
        and len(mutated) == len(original)
        and mutated[:28] == original[:28]
        and reopened_architecture == _ARCHITECTURE,
        f"{result=}, {architecture=}, {reopened_architecture=}",
    )


@pytest.mark.integration
def test_macho_arm32_nop_insertion_replaces_a32_nop_and_preserves_full_state(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        text = _prepare_object_function(binary)
        expect(binary.write_bytes(text["vaddr"], _A32_NOP), "could not seed an A32 NOP candidate")
        binary.save()
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text = _prepare_object_function(binary)
        text_start = text["paddr"]
        text_address = text["vaddr"]
        text_before = binary.read_bytes(text_address, text["size"])
        instructions = binary.get_function_disasm(text_address)
        candidate = next(instruction for instruction in instructions if instruction.get("disasm", "").lower() == "nop")
        expect(
            candidate["size"] == _A32_INSTRUCTION_SIZE
            and binary.read_bytes(candidate["addr"], _A32_INSTRUCTION_SIZE) == _A32_NOP
        )
        semantic_before = {nzcv: _emulate_function(text_before, nzcv) for nzcv in range(16)}
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        mutations = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    semantic_after = {nzcv: _emulate_function(text_after, nzcv) for nzcv in range(16)}
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    expected_changed_offsets = {
        text_start + record["start_address"] - text_address + offset
        for record in mutations
        for offset in record["changed_byte_offsets"]
    }

    expect(
        result["mutations_applied"] == 1
        and len(mutations) == 1
        and mutations[0]["original_bytes"] == _A32_NOP.hex()
        and mutations[0]["mutation_kind"] == "nop_insertion"
        and changed_offsets == expected_changed_offsets
        and semantic_after == semantic_before
        and len(mutated) == len(original)
        and mutated[:28] == original[:28],
        f"A32 NOP replacement changed unsupported bytes or state: {result!r}",
    )


@pytest.mark.integration
def test_macho_arm32_nop_insertion_probability_zero_is_a_byte_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        mutation_pass = NopInsertionPass({"probability": 0.0, "max_nops_per_function": 4, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == original,
        f"probability=0 changed Mach-O ARM32 object: {result!r}",
    )


@pytest.mark.integration
def test_macho_arm32_nop_insertion_leaves_indirect_branch_unchanged(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        expect(binary.write_bytes(text["vaddr"], bytes.fromhex("13ff2fe1")), "could not install `bx r3` fixture")
        binary.save()
    unsafe_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 4, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == unsafe_image,
        f"unsupported indirect branch changed Mach-O ARM32 object: {result!r}",
    )


@pytest.mark.integration
def test_macho_arm32_nop_insertion_rejects_non_object_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    image[12:16] = (2).to_bytes(4, "little")  # MH_EXECUTE is outside the object-only profile.
    target.write_bytes(image)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        architecture = _architecture(binary)
        file_type = binary.r2.cmdj("ij")["core"]["type"]
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(architecture == _ARCHITECTURE and file_type == "Executable file")
    expect(result == {"mutations_applied": 0, "functions_mutated": 0, "total_functions": 0}, result)
    expect(not mutation_pass.get_records(), "unsupported Mach-O executable produced mutation records")
    expect(target.read_bytes() == original, "unsupported Mach-O executable bytes were modified")


@pytest.mark.integration
def test_macho_arm32_nop_insertion_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    source = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, source)
    original = source.read_bytes()
    session = MorphSession(tmp_path / "macho-arm32-nop-validation-rejection")
    target = session.start(source)
    validation_calls: list[dict[str, Any]] = []

    def reject_mutation(_binary: Any, record: dict[str, Any]) -> SimpleNamespace:
        validation_calls.append(record)
        return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=reject_mutation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected ARM32 NOP was counted: {result!r}")
    expect(validation_calls, "validator was not called for any ARM32 NOP candidate")
    expect(
        all(call["mutation_kind"] == "nop_insertion" for call in validation_calls),
        f"unexpected ARM32 NOP validation records: {validation_calls!r}",
    )
    expect(not mutation_pass.get_records(), "rejected ARM32 NOP retained a mutation record")
    expect(target.read_bytes() == original, "validator rejection did not restore the full Mach-O image")
    expect(session.cleanup(), "Mach-O ARM32 NOP validation-rejection session cleanup failed")


@pytest.mark.integration
def test_macho_arm32_nop_insertion_validator_exception_restores_full_image(tmp_path: Path) -> None:
    source = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, source)
    original = source.read_bytes()
    session = MorphSession(tmp_path / "macho-arm32-nop-validator-exception")
    target = session.start(source)
    validation_calls: list[dict[str, Any]] = []

    def fail_validation(_binary: Any, record: dict[str, Any]) -> None:
        validation_calls.append(record)
        raise RuntimeError("injected ARM32 validator failure")

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(RuntimeError, match="injected ARM32 validator failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(len(validation_calls) == 1, f"validator was not called for one ARM32 candidate: {validation_calls!r}")
    expect(not mutation_pass.get_records(), "validator exception retained an ARM32 NOP record")
    expect(target.read_bytes() == original, "validator exception did not restore the full Mach-O image")
    expect(session.cleanup(), "Mach-O ARM32 NOP validator-exception session cleanup failed")


@pytest.mark.integration
def test_macho_arm32_nop_insertion_restores_partial_instruction_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        function = binary.get_functions()[0]
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower().strip() == "mov r3, r3"
        )
        instruction_address = candidate["addr"]
        monkeypatch.setattr(binary, "get_function_disasm", lambda _address: [candidate])
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address == instruction_address and not partial_failure:
                partial_failure = True
                expect(real_write_bytes(address, data[:2]))
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        partial_failure
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == original,
        f"partial ARM32 instruction write was not restored: {result!r}",
    )


@pytest.mark.integration
def test_macho_arm32_nop_insertion_restores_after_failed_instruction_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        function = binary.get_functions()[0]
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower().strip() == "mov r3, r3"
        )
        instruction_address = candidate["addr"]
        monkeypatch.setattr(binary, "get_function_disasm", lambda _address: [candidate])
        real_read_bytes = binary.read_bytes
        readback_attempts = 0

        def fail_first_readback(address: int, size: int) -> bytes:
            nonlocal readback_attempts
            content = real_read_bytes(address, size)
            if address == instruction_address:
                readback_attempts += 1
                if readback_attempts == _READS_THROUGH_FAILED_READBACK:
                    return bytes([content[0] ^ 0xFF, *content[1:]])
            return content

        monkeypatch.setattr(binary, "read_bytes", fail_first_readback)
        mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        readback_attempts >= _READS_REQUIRED_TO_VERIFY_RESTORE,
        f"failed readback did not trigger a verified restore: {readback_attempts}",
    )
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == original,
        f"failed ARM32 readback was not restored: {result!r}",
    )
