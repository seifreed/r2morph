"""Bounded PE32 ARMNT/Thumb block reordering, checked with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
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
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "block_reordering_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "812ce528ab3270997774aa86f3a1e014e9d51af76146b12a0119578a10871c0e"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_RETURN_SENTINEL = 0x600000
_ENTRY_RVA = 0x1000
_FUNCTION_SIZE = 26
_TEXT_FILE_OFFSET = 0x200
_ARMNT_BITS = 16
_ARMNT_MACHINE = 0x1C4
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
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)


def _emulate(image: bytes, sections: list[dict[str, Any]], value: int, flags: int) -> tuple[object, ...]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") == ".text":
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_STACK_BASE, b"\xa5" * 0x10000)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30 | (flags << 28))
    for index, register in enumerate(_REGISTER_IDS[:13]):
        emulator.reg_write(register, (index + 1) * 0x11111111)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.emu_start(_IMAGE_BASE + _ENTRY_RVA + 1, _RETURN_SENTINEL, count=128)
    registers = tuple(emulator.reg_read(register) for register in _REGISTER_IDS)
    stack = bytes(emulator.mem_read(_STACK_BASE, 0x10000))
    return registers, stack


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_preserves_emulated_state(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before_states: list[tuple[object, ...]] = []
    after_states: list[tuple[object, ...]] = []
    values = (0, 1, 0x7FFFFFFF, 0x80000000)
    flag_states = tuple(range(16))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        sections = binary.get_sections()
        before_states = [_emulate(source, sections, value, flags) for value in values for flags in flag_states]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        binary.save()

    expect(
        architecture["format"] == "PE32"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _ARMNT_BITS
        and (read_pe_header(target) or {}).get("machine") == _ARMNT_MACHINE
        and mutation_pass.get_support().supports("PE", "arm"),
        architecture,
    )
    expect(
        pe_rva(address, _IMAGE_BASE) == _ENTRY_RVA
        and size == _FUNCTION_SIZE
        and result["mutations_applied"] == 1
        and mutated_function != original_function,
        result,
    )
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        after_states = [
            _emulate(target.read_bytes(), reopened.get_sections(), value, flags)
            for value in values
            for flags in flag_states
        ]
    expect(before_states == after_states, "PE ARMNT block reordering changed machine state or stack memory")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_rejects_pc_relative_instruction_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    source[_TEXT_FILE_OFFSET + 0x6] = 0x00  # LDR r1, [pc, #0] replaces MOVS r1, #1.
    source[_TEXT_FILE_OFFSET + 0x7] = 0x49
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == source, "PC-relative Thumb input was modified")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_rejects_other_pe_machines_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    header = read_pe_header(_FIXTURE)
    if header is None:
        raise ValueError("fixture PE header could not be read")
    source[header["pe_offset"] + 4 : header["pe_offset"] + 6] = (0x1C0).to_bytes(2, "little")
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == source, "non-ARMNT PE input was modified")
