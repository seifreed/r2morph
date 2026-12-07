"""Bounded PE ARMNT Thumb function outlining, checked with Unicorn."""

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
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "block_reordering_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "812ce528ab3270997774aa86f3a1e014e9d51af76146b12a0119578a10871c0e"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_RETURN_SENTINEL = 0x600000
_ENTRY_RVA = 0x1000
_TEXT_FILE_OFFSET = 0x200
_ARMNT_MACHINE = 0x1C4
_ARMNT_BITS = 16
_MOVS_IMMEDIATE_MASK = 0xF800
_MOVS_IMMEDIATE_OPCODE = 0x2000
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
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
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
    return (
        tuple(emulator.reg_read(register) for register in _REGISTER_IDS),
        bytes(emulator.mem_read(_STACK_BASE, 0x10000)),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_function_outlining_preserves_emulated_state(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    values = (0, 1, 0x7FFFFFFF, 0x80000000)
    flags = tuple(range(16))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        original_function = binary.read_bytes(address, int(function["size"]))
        sections = binary.get_sections()
        before = [_emulate(source, sections, value, flag) for value in values for flag in flags]
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        support = mutation_pass.get_support()
        mutated_function = binary.read_bytes(address, int(function["size"]))
        records = mutation_pass.get_records()
        expect(result["functions_outlined"] == 1 and len(records) == 1, f"Thumb block was not outlined: {result!r}")
        binary.save()

    expect(
        architecture["format"] == "PE32"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _ARMNT_BITS
        and (read_pe_header(target) or {}).get("machine") == _ARMNT_MACHINE
        and support.supports("PE", "arm"),
        architecture,
    )
    expect(mutated_function != original_function, "PE ARMNT function was unchanged")
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        after = [
            _emulate(target.read_bytes(), reopened.get_sections(), value, flag) for value in values for flag in flags
        ]
    expect(before == after, "PE ARMNT function outlining changed machine state or stack memory")


@pytest.mark.integration
def test_pe_armnt_thumb_function_outlining_rejects_pc_relative_instructions_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    # Replace all MOVS immediate instructions with LDR r1,[pc,#0].
    for offset in range(_TEXT_FILE_OFFSET, len(source) - 1, 2):
        if int.from_bytes(source[offset : offset + 2], "little") & _MOVS_IMMEDIATE_MASK == _MOVS_IMMEDIATE_OPCODE:
            source[offset : offset + 2] = bytes.fromhex("0049")
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["functions_outlined"] == 0 and not mutation_pass.get_records(), f"Unsafe Thumb input mutated: {result!r}"
    )
    expect(target.read_bytes() == source, "PC-relative Thumb input was modified")
