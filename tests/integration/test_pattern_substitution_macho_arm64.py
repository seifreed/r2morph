"""Bounded Mach-O AArch64 evidence for the flag-neutral zero-move rewrite."""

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

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm64_pattern_substitution"
_FIXTURE_SHA256 = "241faa8ed61d4391cc6bde28ab56766c855ed3da2b56e2373f7fe9463f106e37"
_ARM64_BITS = 64
_FUNCTION_ADDRESS = 0x100000
_PAGE_SIZE = 0x1000
_INSTRUCTION_SIZE_BYTES = 4


def _run_arm64_function(code: bytes, x0: int, x5: int) -> tuple[int, ...]:
    page = _FUNCTION_ADDRESS & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(_FUNCTION_ADDRESS, code)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, x0)
    emulator.reg_write(UC_ARM64_REG_X4, 0xFEDCBA9876543210)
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
def test_macho_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state(tmp_path: Path) -> None:
    source_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "main")
        address, size = int(function["addr"]), int(function["size"])
        text_section = next(
            section for section in binary.get_sections() if str(section.get("name", "")).endswith("__TEXT.__text")
        )
        text_start = int(text_section["paddr"])
        text_end = text_start + int(text_section["size"])
        function_file_start = text_start + address - int(text_section["vaddr"])
        function_file_end = function_file_start + size
        original = binary.read_bytes(address, size)
        inputs = ((0, 0), (1, 0xFFFFFFFFFFFFFFFF), (0xFFFFFFFE, 1))
        before = [_run_arm64_function(original, x0, x5) for x0, x5 in inputs]

        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, x0, x5) for x0, x5 in inputs]
        support = mutation_pass.get_support()
        binary.save()

    final_bytes = target.read_bytes()
    changed_offsets = {
        offset for offset, (old, new) in enumerate(zip(source_bytes, final_bytes, strict=False)) if old != new
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    expected_values = (42, 43, 40)
    checks = {
        "Mach-O ARM64 target": architecture["format"] == "MACH064" and architecture["bits"] == _ARM64_BITS,
        "declared Mach-O ARM64 support": support.supports("Mach-O", "arm64"),
        "pass applied one real rewrite": result["mutations_applied"] == 1 and mutated != original,
        "rewrite stays within the function and __text": changed_offsets
        == set(range(function_file_start, function_file_start + _INSTRUCTION_SIZE_BYTES))
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "Unicorn observables match for three input states": after == before
        and tuple(state[0] for state in after) == expected_values
        and all(state[2] == 0 for state in after),
        "mutated image remains Mach-O ARM64": reopened_architecture["format"] == "MACH064"
        and reopened_architecture["bits"] == _ARM64_BITS,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})
