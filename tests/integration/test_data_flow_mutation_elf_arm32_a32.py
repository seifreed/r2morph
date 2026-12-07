"""Bounded emulated data-flow evidence for ELF32 ARM A32 leaf code."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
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

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "elf_arm32_data_flow_a32"
_FIXTURE_SOURCE = _FIXTURE.with_suffix(".s")
_FIXTURE_SHA256 = "76ed07111e0b2d7bfae1619c8e73e412e82115a9ac706c8c11ce12197abf9115"
_ARCHITECTURE = ("arm", 32, "ELF32", "ARM", "little")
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


def _emulate_leaf(code: bytes, r0: int, state: dict[int, int], nzcv: int) -> tuple[Any, ...]:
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
        bytes(emulator.mem_read(_STACK_BASE, _PAGE_SIZE)),
    )


@contextmanager
def _open_fixture(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        for function in binary.get_functions():
            binary.r2.cmd(f"af @ {int(function['addr'])}")
        binary._functions_cache = None
        yield binary


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(_FIXTURE_SOURCE.is_file() and hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with _open_fixture(target) as binary:
        architecture = _architecture(binary)
        text = next(section for section in binary.get_sections() if str(section["name"]) == ".text")
        text_start = int(text["vaddr"])
        text_file_start = int(text["paddr"])
        functions = {str(function["name"]).removeprefix("sym."): function for function in binary.get_functions()}
        safe_function = next(function for function in binary.get_functions() if function["name"] == "entry0")
        branch_function = functions["df_branch_leaf"]
        memory_function = functions["df_memory_leaf"]
        safe_address = int(safe_function["addr"])
        branch_address = int(branch_function["addr"])
        memory_address = int(memory_function["addr"])
        safe_original = binary.read_bytes(safe_address, int(safe_function["size"]))
        branch_original = binary.read_bytes(branch_address, int(branch_function["size"]))
        memory_original = binary.read_bytes(memory_address, int(memory_function["size"]))
        inputs = (
            (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
            (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
            (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
        )
        before = [_emulate_leaf(safe_original, r0, state, nzcv) for r0, nzcv, state in inputs]

        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261207})
        branch_candidates = mutation_pass._analyze_candidates(binary, branch_function, "arm32_a32")
        memory_candidates = mutation_pass._analyze_candidates(binary, memory_function, "arm32_a32")
        result = mutation_pass.apply(binary)
        safe_mutated = binary.read_bytes(safe_address, int(safe_function["size"]))
        branch_after = binary.read_bytes(branch_address, int(branch_function["size"]))
        memory_after = binary.read_bytes(memory_address, int(memory_function["size"]))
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
    safe_file_start = text_file_start + safe_address - text_start
    record_original = bytes.fromhex(records[0]["original_bytes"])
    record_mutated = bytes.fromhex(records[0]["mutated_bytes"])
    expected_changed_offsets = {
        safe_file_start + index
        for index, (before_byte, after_byte) in enumerate(zip(record_original, record_mutated, strict=True))
        if before_byte != after_byte
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    checks = {
        "pinned little-endian ELF32 ARM fixture": architecture == reopened_architecture == _ARCHITECTURE,
        "one real liveness-guided register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["function_address"] == safe_address
        and records[0]["original_disasm"] == "mov r1, r0"
        and records[0]["mutated_disasm"] == "mov r12, r0"
        and records[0]["metadata"]["original_register"] == "r1"
        and records[0]["metadata"]["substitute_register"] == "r12",
        "analysis rejects branch and memory functions": branch_candidates == memory_candidates == [],
        "unsupported functions remain byte-identical": branch_after == branch_original
        and memory_after == memory_original,
        "AAPCS return, preserved registers, SP, LR, flags, and stack memory match": before == after,
        "only recorded destination-register encoding changed": changed_offsets == expected_changed_offsets
        and changed_offsets <= set(range(text_file_start, text_file_start + int(text["size"]))),
        "ELF layout and support declaration remain bounded": len(original) == len(mutated)
        and ("ELF", "arm") in support.target_cells,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


def test_elf_arm32_a32_gate_rejects_other_targets_and_instruction_classes() -> None:
    expect(DataFlowMutationPass._normalize_architecture("arm", 32) == "arm")
    expect(
        DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32") == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32", is_elf_arm32_a32=True) is None
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32", is_macho_arm32_a32=True)
        == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "MACH0", is_elf_arm32_a32=True)
        == "unsupported format"
    )
    supported = DataFlowMutationPass._has_unsupported_arm32_a32_instruction
    expect(not supported({"disasm": "mov r12, r0", "size": 4}))
    expect(not supported({"disasm": "bx lr", "size": 4}))
    expect(supported({"disasm": "movs r0, r1", "size": 4}))
    expect(supported({"disasm": "ldr r1, [r0]", "size": 4}))
    expect(supported({"disasm": "beq 0x20", "size": 4}))
    expect(supported({"disasm": "mov r1, r0", "size": 2}))
