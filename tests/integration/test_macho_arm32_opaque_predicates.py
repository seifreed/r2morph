"""Bounded emulated evidence for Mach-O ARMv7 A32 opaque predicates."""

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
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_opaque_predicates.o"
_FIXTURE_SHA256 = "2af4979b2e9f8330984a3094fbf0cb0c4e0c6ed0ea14e4c8b86b98bb67c77dc3"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7", "little")
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_PREDICATE_ADDRESS = 0
_ORIGINAL_PREDICATE = bytes.fromhex("00f020e300f020e300f020e3")
_MUTATED_PREDICATE = bytes.fromhex("0100000a0000001a0cc0a0e1")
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
)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"], info["endian"]


def _emulate_function(code: bytes, function_offset: int, r0: int, nzcv: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, 0x1000)
    stop = _CODE_BASE + 0x800
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, stop)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.emu_start(_CODE_BASE + function_offset, stop, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@contextmanager
def _open_and_analyze(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        # Mach-O object files do not expose this local test function through a symtab.
        binary.r2.cmd(f"af @ {int(text['vaddr'])}")
        binary._functions_cache = None
        yield binary


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_preserves_emulated_observables(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM32 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with _open_and_analyze(target) as binary:
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        text_start = int(text["vaddr"])
        text_size = int(text["size"])
        text_file_start = int(text["paddr"])
        architecture = _architecture(binary)
        function = next(function for function in binary.get_functions() if int(function["addr"]) == text_start)
        original_text = binary.read_bytes(text_start, text_size)
        original_observables = {
            (r0, nzcv): _emulate_function(original_text, int(function["addr"]) - text_start, r0, nzcv)
            for r0 in (0, 1, 0x12345678, 0xFFFFFFFF)
            for nzcv in range(16)
        }

        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        mutated_observables = {
            (r0, nzcv): _emulate_function(mutated_text, int(function["addr"]) - text_start, r0, nzcv)
            for r0 in (0, 1, 0x12345678, 0xFFFFFFFF)
            for nzcv in range(16)
        }
        support = mutation_pass.get_support()
        binary.save()

    final = target.read_bytes()
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(source, final, strict=False)) if before != after
    }
    predicate_file_start = text_file_start + _PREDICATE_ADDRESS - text_start
    expected_changed_offsets = {
        predicate_file_start + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_PREDICATE, _MUTATED_PREDICATE, strict=True))
        if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_disassembly = reopened.r2.cmdj(f"pdj 3 @ {_PREDICATE_ADDRESS}")

    checks = {
        "pinned little-endian Mach-O ARMv7 fixture": hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256
        and architecture == _ARCHITECTURE,
        "one real three-instruction A32 predicate mutation": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == _ORIGINAL_PREDICATE.hex()
        and records[0]["mutated_bytes"] == _MUTATED_PREDICATE.hex()
        and records[0]["metadata"]["architecture_mode"] == "A32"
        and records[0]["metadata"]["predicate_type"] == "always_true",
        "branches converge beyond unreachable instruction": [item["disasm"] for item in mutated_disassembly]
        == ["beq 0xc", "bne 0xc", "mov ip, ip"],
        "only the selected predicate prefix changed": changed_offsets == expected_changed_offsets,
        "all GPRs, stack, link register, and CPSR match over input and NZCV samples": original_observables
        == mutated_observables,
        "Mach-O header, size, and architecture remain valid": len(source) == len(final)
        and reopened_architecture == _ARCHITECTURE,
        "support declaration includes only the intended Mach-O ARM cell": support.supports("Mach-O", "arm"),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_rejects_non_nop_entry_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with _open_and_analyze(target) as binary:
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        binary.write_bytes(int(text["vaddr"]), bytes.fromhex("0000a0e1"))  # mov r0, r0
        binary.save()

    unsupported = target.read_bytes()
    with _open_and_analyze(target) as binary:
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == unsupported,
        {"result": result, "records": mutation_pass.get_records()},
    )


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with _open_and_analyze(target) as binary:
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"probability-zero pass attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero pass changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    partial_writes: list[int] = []

    with _open_and_analyze(target) as binary:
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
                expect(len(data) > 1, "expected a multi-byte predicate write")
                expect(real_write(address, data[:1]), "could not inject a partial predicate write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not reach a partial predicate write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_file, "partial-write rollback changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    with _open_and_analyze(target) as binary:
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "opaque predicate did not reach the rejecting validator")
    expect(all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls))
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_opaque_predicate_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with _open_and_analyze(target) as binary:
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: (_ for _ in ()).throw(RuntimeError("validator failed")),
            )
        )
        with pytest.raises(RuntimeError, match="validator failed"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained opaque-predicate records")
    expect(target.read_bytes() == original, "validator exception changed the complete Mach-O object")


def test_arm32_conditional_branch_encoder_checks_a32_alignment_and_reach() -> None:
    expect(OpaquePredicatePass._arm32_branch(0x100C, 0x1000, condition=0) == bytes.fromhex("0100000a"))
    expect(OpaquePredicatePass._arm32_branch(0x100C, 0x1004, condition=1) == bytes.fromhex("0000001a"))
    expect(OpaquePredicatePass._arm32_branch(0x1002, 0x1000, condition=0) is None)
    expect(OpaquePredicatePass._arm32_branch(0x1000 + (1 << 25) + 8, 0x1000, condition=0) is None)
    expect(OpaquePredicatePass._arm32_branch(0x1000, 0x1000, condition=0xE) is None)
