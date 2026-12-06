"""Bounded PE32+ ARM64 evidence for the flag-neutral zero-move rewrite."""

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
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.exe"
_FIXTURE_SHA256 = "45845673b9f5948083f3853b2e5e606e77dfc709e611d18721a74dba6db680db"
_FUNCTION_ADDRESS = 0x1000
_PATCH_ADDRESS = _FUNCTION_ADDRESS + 4
_PAGE_SIZE = 0x1000
_INSTRUCTION_SIZE_BYTES = 4
_EXPECTED_RETURN_VALUE = 42


def _run_arm64_function(code: bytes, x4: int, x5: int) -> tuple[int, ...]:
    page = _FUNCTION_ADDRESS & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(_FUNCTION_ADDRESS, code)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X4, x4)
    emulator.reg_write(UC_ARM64_REG_X5, x5)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_FUNCTION_ADDRESS, stop, count=256)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_SP,
            UC_ARM64_REG_X30,
            UC_ARM64_REG_NZCV,
            UC_ARM64_REG_PC,
        )
    )


@pytest.mark.integration
def test_pe_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state(tmp_path: Path) -> None:
    source_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    # Turn the fixture's single NOP into the exact instruction under test.
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        replacement_input = binary.assemble("mov w5, wzr", _PATCH_ADDRESS)
        expect(architecture["format"] == "PE32+" and architecture["machine"] == "ARM64")
        expect(len(replacement_input) == _INSTRUCTION_SIZE_BYTES)
        expect(binary.write_bytes(_PATCH_ADDRESS, replacement_input))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        text_section = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text_section["paddr"])
        text_end = text_start + int(text_section["size"])
        function_file_start = text_start + address - int(text_section["vaddr"])
        function_file_end = function_file_start + size
        original = binary.read_bytes(address, size)
        inputs = ((0, 0), (0x123456789ABCDEF0, 0xFEDCBA9876543210), (0xFFFFFFFFFFFFFFFF, 1))
        before = [_run_arm64_function(original, x4, x5) for x4, x5 in inputs]

        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206}).apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, x4, x5) for x4, x5 in inputs]

    final_bytes = target.read_bytes()
    changed_offsets = {
        offset for offset, (old, new) in enumerate(zip(source_bytes, final_bytes, strict=False)) if old != new
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pass applied one real rewrite": result["mutations_applied"] == 1 and mutated != original,
        "rewrite stays within the function and .text": changed_offsets
        == set(range(function_file_start + _INSTRUCTION_SIZE_BYTES, function_file_start + 2 * _INSTRUCTION_SIZE_BYTES))
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "Unicorn observables match for three input states": after == before
        and all(state[0] == _EXPECTED_RETURN_VALUE and state[2] == 0 for state in after),
        "mutated image remains PE32+ ARM64": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})
