"""Bounded emulated CFF evidence for Mach-O ARM32/A32."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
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
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "control_flow_flattening_macho_arm32_a32.o"
_FIXTURE_SHA256 = "55265d895eabe2b4ecc35f40c7f3f5dcb57a6eb9674d9d4dee26e1f8a61c6b17"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7", "little")
_CODE_BASE = 0x100000
_CODE_SIZE = 0x1000
_STACK_BASE = 0x400000
_STACK_SIZE = 0x1000
_NOP_RUN_OFFSET = 8
_NOP_RUN = bytes.fromhex("00f020e300f020e300f020e3")
_BRANCH_OVER_DEAD_CODE = bytes.fromhex("010000ea01c08ce201c08ce2")
_REGISTER_IDS = (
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


def _emulate(code: bytes, r0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN
    )
    emulator.mem_map(_CODE_BASE, _CODE_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, value in zip(_REGISTER_IDS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _CODE_BASE + 0xFFC)
    emulator.emu_start(_CODE_BASE, _CODE_BASE + 0xFFC, count=64)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTER_IDS),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@contextmanager
def _open_fixture(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd("af @ 0")
        binary._functions_cache = None
        yield binary


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with _open_fixture(target) as binary:
        sections = binary.get_sections()
        text = next(section for section in sections if str(section["name"]).endswith("__text"))
        text_start, text_size, text_file_start = int(text["vaddr"]), int(text["size"]), int(text["paddr"])
        original_text = binary.read_bytes(text_start, text_size)
        before = {
            (value, nzcv): _emulate(original_text, value, nzcv)
            for value in (0, 1, 0x12345678, 0xFFFFFFFF)
            for nzcv in range(16)
        }
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        mutated_text = binary.read_bytes(text_start, text_size)
        after = {
            (value, nzcv): _emulate(mutated_text, value, nzcv)
            for value in (0, 1, 0x12345678, 0xFFFFFFFF)
            for nzcv in range(16)
        }
        support = mutation_pass.get_support()
        binary.save()

    changed = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before_byte != after_byte
    }
    expect(
        result["mutations_applied"] == 1
        and original_text[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _NOP_RUN
        and mutated_text[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _BRANCH_OVER_DEAD_CODE,
        result,
    )
    expect(before == after, "A32 branch-over-dead-code changed registers, flags, stack, or return state")
    expect(changed == set(range(text_file_start + _NOP_RUN_OFFSET, text_file_start + _NOP_RUN_OFFSET + len(_NOP_RUN))))
    expect(support.supports("Mach-O", "arm"), support)
    expect(len(original_file) == len(target.read_bytes()), "Mach-O file size changed")


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_rejects_non_nop_bytes_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with _open_fixture(target) as binary:
        expect(binary.write_bytes(_NOP_RUN_OFFSET, bytes.fromhex("0000a0e10000a0e1")))
        binary.save()

    before = target.read_bytes()
    with _open_fixture(target) as binary:
        mutation_pass = ControlFlowFlatteningPass({"probability": 1.0, "max_functions_to_flatten": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == before)


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with _open_fixture(target) as binary:
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 0.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"probability-zero pass attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero pass changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    partial_writes: list[int] = []

    with _open_fixture(target) as binary:
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        text_start, text_size = int(text["vaddr"]), int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            offset = address - text_start
            original_bytes = original_text[offset : offset + len(data)]
            current = binary.read_bytes(address, len(data))
            if data not in (current, original_bytes):
                partial_writes.append(address)
                expect(len(data) > 1, "expected a multi-byte control-flow patch")
                expect(real_write(address, data[:1]), "could not inject a partial control-flow write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not reach a partial control-flow write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_file, "partial-write rollback changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    with _open_fixture(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "control-flow flattening did not reach the rejecting validator")
    expect(all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls))
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_control_flow_flattening_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with _open_fixture(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: (_ for _ in ()).throw(RuntimeError("validator failed")),
            )
        )
        with pytest.raises(RuntimeError, match="validator failed"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained control-flow records")
    expect(target.read_bytes() == original, "validator exception changed the complete Mach-O object")
