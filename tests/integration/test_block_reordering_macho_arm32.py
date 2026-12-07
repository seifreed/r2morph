from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, Uc, arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass, _macho_arm32_metadata_is_safe
from tests.utils.assertions import expect

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_FIXTURE = _FIXTURE_DIR / "block_reordering_macho_arm32.o"
_FIXTURE_SHA256 = "26a9d1e575eba7df968cbbfdfd78fc1ee1f4cbcf5087817f2b796e61d6b18fed"
_EXTERNAL_XREF = _FIXTURE_DIR / "block_reordering_macho_arm32_external_xref.o"
_EXTERNAL_XREF_SHA256 = "95b890a880079d16a2a13f39707827238178063b5a10b48097fed6c6c9eb613f"
_CODE_BASE = 0x100000
_STOP = _CODE_BASE + 0x1000
_PAGE_SIZE = 0x1000
_FUNCTION_SIZE = 40
_EXTERNAL_XREF_FROM = 40
_FUNCTION: dict[str, Any] = {"addr": 0, "size": _FUNCTION_SIZE, "name": "_reorder_leaf"}
_INPUTS = (0, 1, 2, 0xFFFFFFFF, 0x100)
_FLAGS = (0, 0x20000000, 0x40000000, 0x80000000, 0xA0000000)


def _run_function(code: bytes, value: int, flags: int) -> tuple[Any, ...]:
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, 2 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_write(_CODE_BASE + _PAGE_SIZE, bytes((i * 13 + 5) & 0xFF for i in range(_PAGE_SIZE)))
    for index in range(13):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), 0x1000 + index * 0x111)
    emulator.reg_write(arm_const.UC_ARM_REG_R0, value)
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, 0x13 | flags)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, _CODE_BASE + 2 * _PAGE_SIZE - 16)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _STOP)
    emulator.emu_start(_CODE_BASE, _STOP, count=128)
    result = (
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
        bytes(emulator.mem_read(_CODE_BASE + _PAGE_SIZE, _PAGE_SIZE)),
    )
    emulator.emu_stop()
    return result


def _prime_object_analysis(binary: Binary) -> None:
    binary.analyze("aaa")
    binary.r2.cmd("af @ 0")
    binary._functions_cache = [_FUNCTION.copy()]


@pytest.mark.integration
def test_macho_arm32_block_reordering_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        expect(
            binary.get_arch_info()
            == {"arch": "arm", "bits": 32, "endian": "little", "format": "MACH0", "machine": "v7"}
        )
        expect(_macho_arm32_metadata_is_safe(binary))
        before = binary.read_bytes(0, _FUNCTION_SIZE)
        before_states = [_run_function(before, value, flags) for value in _INPUTS for flags in _FLAGS]
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        after = binary.read_bytes(0, _FUNCTION_SIZE)
        after_states = [_run_function(after, value, flags) for value in _INPUTS for flags in _FLAGS]
        support = BlockReorderingPass().get_support()
        binary.save()
        updated_file = target.read_bytes()

    expect(support.supports("Mach-O", "arm"), support)
    expect(result["mutations_applied"] == 1 and after != before, result)
    expect(before_states == after_states, "Mach-O ARM32 block reordering changed machine state or memory")
    expect([state[0][0] for state in after_states[:: len(_FLAGS)]] == [0, 1, 2, 2, 2])
    changed_offsets = {i for i, (a, b) in enumerate(zip(original_file, updated_file, strict=True)) if a != b}
    expect(bool(changed_offsets) and changed_offsets <= set(range(0x118, 0x118 + _FUNCTION_SIZE)), changed_offsets)
    expect(len(updated_file) == len(original_file), "Mach-O object size changed")


@pytest.mark.integration
def test_macho_arm32_block_reordering_rejects_external_xrefs_without_writes(tmp_path: Path) -> None:
    original = _EXTERNAL_XREF.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _EXTERNAL_XREF_SHA256)
    target = tmp_path / _EXTERNAL_XREF.name
    shutil.copyfile(_EXTERNAL_XREF, target)

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        expect(any(xref.get("from") == _EXTERNAL_XREF_FROM for xref in binary.r2.cmdj("axtj @ 0x18") or []))
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == original, "external-reference input was modified")


@pytest.mark.integration
def test_macho_arm32_block_reordering_rejects_unsupported_instructions_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        original_code = binary.read_bytes(0, _FUNCTION_SIZE)
        expect(binary.write_bytes(0, bytes.fromhex("000090e5")))  # ldr r0, [r0]
        mutated_input = binary.read_bytes(0, _FUNCTION_SIZE)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(mutated_input != original_code)
    expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes()[0x118 : 0x118 + _FUNCTION_SIZE] == mutated_input)
