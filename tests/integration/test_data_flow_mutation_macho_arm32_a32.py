"""Bounded emulated data-flow evidence for Mach-O ARMv7 A32 leaf code."""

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
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_data_flow_a32.o"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_data_flow_a32.s"
_FIXTURE_SHA256 = "156205fb7fa7900661ae4c85ee7efe0ffc4bcb1f433b88adb1b735983c112df7"
_ARCHITECTURE = ("arm", 32, "MACH0", "v7", "little")
_PREFIX_ADDRESS = 0
_SAFE_FUNCTION_ADDRESS = 8
_BRANCH_FUNCTION_ADDRESS = 20
_MEMORY_FUNCTION_ADDRESS = 44
_PAGE_SIZE = 0x1000
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_CALLEE_SAVED = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
_ABI_OBSERVABLE_REGISTERS = (UC_ARM_REG_R0, *_CALLEE_SAVED, UC_ARM_REG_SP, UC_ARM_REG_LR)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"], info["endian"]


def _emulate_leaf(code: bytes, r0: int, state: dict[int, int], nzcv: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, _PAGE_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE)
    stop = _CODE_BASE + 0x800
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, stop)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    for register, value in state.items():
        emulator.reg_write(register, value)
    emulator.emu_start(_CODE_BASE, stop, count=64)
    return (
        *(emulator.reg_read(register) for register in _ABI_OBSERVABLE_REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000030,
    )


@contextmanager
def _open_fixture(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        for address in (_PREFIX_ADDRESS, _SAFE_FUNCTION_ADDRESS, _BRANCH_FUNCTION_ADDRESS, _MEMORY_FUNCTION_ADDRESS):
            binary.r2.cmd(f"af @ {address}")
        binary._functions_cache = None
        yield binary


@pytest.mark.integration
def test_macho_arm32_a32_data_flow_mutates_supported_leaf_and_preserves_abi(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(_FIXTURE_SOURCE.is_file() and hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with _open_fixture(target) as binary:
        architecture = _architecture(binary)
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        text_start = int(text["vaddr"])
        text_file_start = int(text["paddr"])
        functions = {int(function["addr"]): function for function in binary.get_functions()}
        safe_function = functions[_SAFE_FUNCTION_ADDRESS]
        branch_function = functions[_BRANCH_FUNCTION_ADDRESS]
        memory_function = functions[_MEMORY_FUNCTION_ADDRESS]
        safe_original = binary.read_bytes(_SAFE_FUNCTION_ADDRESS, int(safe_function["size"]))
        branch_original = binary.read_bytes(_BRANCH_FUNCTION_ADDRESS, int(branch_function["size"]))
        memory_original = binary.read_bytes(_MEMORY_FUNCTION_ADDRESS, int(memory_function["size"]))
        inputs = (
            (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
            (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
            (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
        )
        before = [_emulate_leaf(safe_original, r0, state, nzcv) for r0, nzcv, state in inputs]

        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206})
        branch_candidates = mutation_pass._analyze_candidates(binary, branch_function, "arm32_a32")
        memory_candidates = mutation_pass._analyze_candidates(binary, memory_function, "arm32_a32")
        result = mutation_pass.apply(binary)
        safe_mutated = binary.read_bytes(_SAFE_FUNCTION_ADDRESS, int(safe_function["size"]))
        branch_after = binary.read_bytes(_BRANCH_FUNCTION_ADDRESS, int(branch_function["size"]))
        memory_after = binary.read_bytes(_MEMORY_FUNCTION_ADDRESS, int(memory_function["size"]))
        after = [_emulate_leaf(safe_mutated, r0, state, nzcv) for r0, nzcv, state in inputs]
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original, mutated, strict=True))
        if before_byte != after_byte
    }
    safe_file_start = text_file_start + _SAFE_FUNCTION_ADDRESS - text_start
    expected_changed_offsets = {
        safe_file_start + index
        for index, (before_byte, after_byte) in enumerate(
            zip(bytes.fromhex(records[0]["original_bytes"]), bytes.fromhex(records[0]["mutated_bytes"]), strict=True)
        )
        if before_byte != after_byte
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    checks = {
        "pinned little-endian Mach-O ARMv7 A32 fixture": architecture == reopened_architecture == _ARCHITECTURE,
        "one real liveness-guided register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["function_address"] == _SAFE_FUNCTION_ADDRESS
        and records[0]["original_disasm"] == "mov r1, r0"
        and records[0]["mutated_disasm"] == "mov r12, r0"
        and records[0]["metadata"]["original_register"] == "r1"
        and records[0]["metadata"]["substitute_register"] == "r12",
        "analysis rejects branch and memory functions": branch_candidates == memory_candidates == [],
        "unsupported functions remain byte-identical": branch_after == branch_original
        and memory_after == memory_original,
        "AAPCS return, preserved registers, SP, LR, and flags match": before == after,
        "only recorded destination-register encoding changed": changed_offsets == expected_changed_offsets
        and changed_offsets <= set(range(text_file_start, text_file_start + int(text["size"]))),
        "Mach-O layout and support declaration remain bounded": len(original) == len(mutated)
        and support.supports("Mach-O", "arm")
        and support.supports("ELF", "arm"),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


def test_macho_arm32_a32_gate_rejects_other_formats_and_instruction_classes() -> None:
    expect(DataFlowMutationPass._normalize_architecture("arm", 32) == "arm")
    expect(
        DataFlowMutationPass._unsupported_target_reason("arm32_a32", "MACH0") == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32") == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "MACH0", is_macho_arm32_a32=True) is None
    )
    supported = DataFlowMutationPass._has_unsupported_arm32_a32_instruction
    expect(not supported({"disasm": "mov r12, r0", "size": 4}))
    expect(not supported({"disasm": "bx lr", "size": 4}))
    expect(supported({"disasm": "movs r0, r1", "size": 4}))
    expect(supported({"disasm": "ldr r1, [r0]", "size": 4}))
    expect(supported({"disasm": "beq 0x20", "size": 4}))
    expect(supported({"disasm": "mov r1, r0", "size": 2}))


@pytest.mark.integration
def test_macho_arm32_a32_data_flow_probability_zero_is_full_object_noop(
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
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 5, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"probability-zero pass attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero pass changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_data_flow_partial_write_restores_full_object(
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
                expect(len(data) > 1, "expected a multi-byte register substitution")
                expect(real_write(address, data[:1]), "could not inject a partial register substitution")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not reach a partial register-substitution write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_file, "partial-write rollback changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_data_flow_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    with _open_fixture(target) as binary:
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "data-flow mutation did not reach the rejecting validator")
    expect(all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls))
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_data_flow_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with _open_fixture(target) as binary:
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: (_ for _ in ()).throw(RuntimeError("validator failed")),
            )
        )
        with pytest.raises(RuntimeError, match="data-flow mutation validation failed") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(isinstance(raised.value.__cause__, RuntimeError) and str(raised.value.__cause__) == "validator failed")
    expect(not mutation_pass.get_records(), "validator exception retained data-flow records")
    expect(target.read_bytes() == original, "validator exception changed the complete Mach-O object")
