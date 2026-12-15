"""Bounded emulated FunctionOutlining evidence for Mach-O A32 objects."""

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
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_macho_arm32.o"
_FIXTURE_SHA256 = "9e0d1b474db9da795f93b3124cfde32cf4facafa023728970b53e4f32d61397c"
_FUNCTION_ADDRESS = 0
_FUNCTION_SIZE = 12
_CAVE_ADDRESS = 12
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_STACK_SIZE = 0x1000
_RETURN_ADDRESS = _CODE_BASE + 0xFFC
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
)


def _copy_pinned_fixture(tmp_path: Path) -> Path:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    return target


def _prepare(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if str(section.get("name", "")).endswith("__text"))
    binary.r2.cmd(f"af @ 0x{_FUNCTION_ADDRESS:x}")
    binary._functions_cache = None
    function = next(function for function in binary.get_functions() if function.get("addr") == _FUNCTION_ADDRESS)
    return text, function


def _run(code: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN
    )
    emulator.mem_map(_CODE_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_ADDRESS)
    emulator.emu_start(_CODE_BASE + _FUNCTION_ADDRESS, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR),
        emulator.reg_read(UC_ARM_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_macho_arm32_function_outlining_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    inputs = (0, 1, 0x12345678, 0xFFFFFFFF)
    flags = range(16)

    with Binary(target, writable=True) as binary:
        text, function = _prepare(binary)
        text_start = int(text["vaddr"])
        text_size = int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        before = [_run(original_text, value, nzcv) for value in inputs for nzcv in flags]
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_run(updated_text, value, nzcv) for value in inputs for nzcv in flags]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    text_file_start = int(text["paddr"])
    allowed = set(range(text_file_start, text_file_start + _FUNCTION_SIZE)) | set(
        range(text_file_start + _CAVE_ADDRESS, text_file_start + _CAVE_ADDRESS + _FUNCTION_SIZE)
    )
    expect(support.supports("Mach-O", "arm"), support)
    expect(function["size"] == _FUNCTION_SIZE)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == _FUNCTION_ADDRESS and records[0]["size"] == _FUNCTION_SIZE)
    expect(before == after, "Mach-O A32 function outlining changed architectural state")
    expect([state[0][0] for state in after[:: len(flags)]] == [value + 7 & 0xFFFFFFFF for value in inputs])
    expect(bool(changed) and changed <= allowed, changed)
    expect(len(original_file) == len(after_file), "Mach-O object layout changed")


@pytest.mark.integration
def test_macho_arm32_function_outlining_rejects_referenced_cave_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        cmdj = binary.r2.cmdj

        def cmdj_with_cave_xref(command: str) -> Any:
            if command == f"axtj @ 0x{_CAVE_ADDRESS:x}":
                return [{"from": 0x100, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_cave_xref)
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "referenced Mach-O A32 cave was modified")


@pytest.mark.integration
@pytest.mark.parametrize("xref_response", [None, {}, "unavailable"])
def test_macho_arm32_function_outlining_fails_closed_on_unavailable_xrefs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, xref_response: Any
) -> None:
    target = _copy_pinned_fixture(tmp_path)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        cmdj = binary.r2.cmdj

        def malformed_xrefs(command: str) -> Any:
            if command.startswith("axtj @ "):
                return xref_response
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", malformed_xrefs)
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0, f"unverifiable xrefs were accepted: {xref_response!r}")
    expect(target.read_bytes() == before, "unverifiable Mach-O A32 xrefs allowed a write")


@pytest.mark.integration
def test_macho_arm32_function_outlining_probability_zero_is_full_object_noop(tmp_path: Path) -> None:
    target = _copy_pinned_fixture(tmp_path)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["functions_outlined"] == result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O A32 outlining retained records")
    expect(target.read_bytes() == before, "probability-zero Mach-O A32 outlining changed the whole object")


@pytest.mark.integration
def test_macho_arm32_function_outlining_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _copy_pinned_fixture(tmp_path)
    before = target.read_bytes()
    partial_write_attempted = False

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_attempted
            previous = binary.read_bytes(address, len(data))
            if not partial_write_attempted and data != previous:
                partial_write_attempted = True
                expect(len(data) > 1, f"Mach-O A32 outlining write is too short to split: {data!r}")
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_attempted, "Mach-O A32 outlining did not attempt a changed write")
    expect(result["functions_outlined"] == result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained Mach-O A32 records")
    expect(target.read_bytes() == before, "partial-write rollback changed the whole Mach-O A32 object")


@pytest.mark.integration
def test_macho_arm32_function_outlining_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = _copy_pinned_fixture(tmp_path)
    before = target.read_bytes()
    validation_calls: list[dict[str, object]] = []
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
    )

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O A32 outlining did not reach validator rejection")
    expect(result["functions_outlined"] == result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained Mach-O A32 records")
    expect(target.read_bytes() == before, "validation rejection changed the whole Mach-O A32 object")


@pytest.mark.integration
def test_macho_arm32_function_outlining_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = _copy_pinned_fixture(tmp_path)
    before = target.read_bytes()
    validation_calls: list[dict[str, object]] = []

    def raise_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validation_calls.append(record)
        raise RuntimeError("forced Mach-O A32 FunctionOutlining validation failure")

    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 31})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation,
        ),
    )

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        with pytest.raises(RuntimeError, match="forced Mach-O A32 FunctionOutlining validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O A32 outlining did not reach validation exception")
    expect(not mutation_pass.get_records(), "validation exception retained Mach-O A32 records")
    expect(target.read_bytes() == before, "validation exception changed the whole Mach-O A32 object")
