"""Bounded pattern-only PolymorphicEngine evidence for ELF AArch64."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_FUNCTIONS = """.text
.global _start
.type _start,%function
_start:
    b .
.size _start, .-_start
.global transform
.type transform,%function
transform:
    mov x8, xzr
    add x0, x0, x8
    .rept 3
    nop
    .endr
    ret
.size transform, .-transform
"""
_ENGINE_CONFIG = {
    "seed": 20261206,
    "force_different": True,
    "max_iterations": 2,
    "enable_substitution": False,
    "enable_pattern_substitution": True,
    "enable_dead_code": False,
    "enable_reordering": False,
    "enable_flattening": False,
    "enable_virtualization": False,
    "enable_string_obfuscation": False,
    "enable_mobility": False,
    "enable_outlining": False,
}
_REGISTERS = (
    *(getattr(arm64_const, f"UC_ARM64_REG_X{index}") for index in range(31)),
    arm64_const.UC_ARM64_REG_SP,
    arm64_const.UC_ARM64_REG_NZCV,
    arm64_const.UC_ARM64_REG_PC,
)


def _build_fixture(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    source, obj, image = (tmp_path / name for name in ("poly_aarch64.s", "poly_aarch64.o", "poly_aarch64.elf"))
    source.write_text(_FUNCTIONS, encoding="ascii")
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires clang and ld.lld")
    run_command([clang, "--target=aarch64-linux-gnu", "-c", str(source), "-o", str(obj)], check=True, text=True)
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", str(obj), "-o", str(image)],
        check=True,
        text=True,
    )
    return image


def _emulate(code: bytes, address: int, value: int) -> tuple[int, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    emulator: Any = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    for index in range(1, 31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(address, stop, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_elf_aarch64_polymorphic_engine_pattern_profile_preserves_observables(tmp_path: Path) -> None:
    image = _build_fixture(tmp_path)
    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        symbol = next(item for item in binary.r2.cmdj("isj") if item.get("name") == "transform")
        address, size = int(symbol["vaddr"]), int(symbol["size"])
        before_code = binary.read_bytes(address, size)
        values = (0, 1, 0x123456789ABCDEF0)
        before = tuple(_emulate(before_code, address, value) for value in values)
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        after_code = binary.read_bytes(address, size)
        after = tuple(_emulate(after_code, address, value) for value in values)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    expect(mutation_pass.get_support().supports("ELF", "arm64"))
    expect(result["PatternSubstitution_count"] == 1 and result["mutations_applied"] == 1, result)
    expect(len(records) == 1 and records[0]["original_disasm"] == "mov x8, xzr")
    expect(before_code[:4] != after_code[:4] and before_code[4:] == after_code[4:])
    expect(after == before and all(state[0] == value for state, value in zip(after, values, strict=True)))


@pytest.mark.integration
def test_elf_aarch64_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    fixture = _build_fixture(tmp_path / "source")
    assert_disabled_profile_is_full_file_noop(fixture, tmp_path, "aaa")


@pytest.mark.integration
def test_elf_aarch64_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    fixture = _build_fixture(tmp_path / "source")
    assert_partial_write_restores_full_file(fixture, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aaa")


@pytest.mark.integration
def test_elf_aarch64_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    fixture = _build_fixture(tmp_path / "source")
    assert_validation_rejection_restores_full_file(fixture, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aaa")
