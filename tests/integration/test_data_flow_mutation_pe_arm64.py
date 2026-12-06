"""Bounded PE ARM64 evidence for data-flow register substitutions."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ARM64_BITS = 64
_EXPECTED_RETURN_VALUE = 42
_PAGE_SIZE = 0x1000


def _run_arm64_function(code: bytes, address: int, value: int) -> tuple[int, int, int, int, int]:
    page = address & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(address, stop, count=256)
    return (
        emulator.reg_read(UC_ARM64_REG_X0),
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
        emulator.reg_read(UC_ARM64_REG_PC),
    )


@pytest.mark.integration
def test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics(tmp_path: Path) -> None:
    original_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_file_start = int(text["paddr"])
        text_file_end = text_file_start + int(text["size"])
        function_file_start = text_file_start + address - int(text["vaddr"])
        function_file_end = function_file_start + size
        original_code = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206})
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

    mutated_bytes = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original_bytes, mutated_bytes, strict=False))
        if before_byte != after_byte
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "target is ARM64 PE32+": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "a real data-flow mutation was applied": result["mutations_applied"] > 0 and mutated_code != original_code,
        "changed file bytes stay in the target function and .text": bool(changed_offsets)
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_file_start <= offset < text_file_end for offset in changed_offsets),
        "Unicorn observables match for three input states": after == before
        and all(state[0] == _EXPECTED_RETURN_VALUE for state in after),
        "mutated PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})
