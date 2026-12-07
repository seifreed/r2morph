"""Bounded emulated CodeMobility evidence for PE ARMNT Thumb."""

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
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "a354948ba36534e76b25994ba8e3a41dc7ed7d94d2fa698468bf7b9949d97a94"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_STACK_SIZE = 0x1000
_RETURN_SENTINEL = 0x600000
_ENTRY_RVA = 0x1000
_MOVED_BLOCK_RVA = 0x1006
_MOVED_BLOCK_SIZE = 4
_CAVE_RVA = 0x100E
_TEXT_FILE_OFFSET = 0x200
_ARMNT_MACHINE = 0x1C4
_ARMNT_BITS = 16
_ENTRY_FUNCTION_SIZE = 10
_EXPECTED_RETURN_VALUE = 42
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
_ENGINE_CONFIG = {"probability": 1.0, "seed": 20261207}


def test_thumb_branch_encoder_checks_alignment_and_signed_range() -> None:
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x1004) == bytes.fromhex("00e0"))
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x1802) == bytes.fromhex("ffe3"))
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x0804) == bytes.fromhex("00e4"))
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x1005) is None)
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x1804) is None)
    expect(CodeMobilityPass._thumb_branch(0x1000, 0x0802) is None)


def _emulate(image: bytes, text: dict[str, Any], value: int, flags: int) -> tuple[tuple[int, ...], bytes]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    text_address = pe_va(int(text["vaddr"]), _IMAGE_BASE)
    text_offset = int(text["paddr"])
    text_size = int(text["size"])
    emulator.mem_write(text_address, image[text_offset : text_offset + text_size])
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    stack_before = bytes(range(256)) * 4
    emulator.mem_write(_STACK_BASE, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30 | (flags << 28))
    for index, register in enumerate(_REGISTER_IDS[:13]):
        emulator.reg_write(register, (index + 1) * 0x11111111)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.emu_start(_IMAGE_BASE + _ENTRY_RVA + 1, _RETURN_SENTINEL, count=128)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTER_IDS),
        bytes(emulator.mem_read(_STACK_BASE, len(stack_before))),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_code_mobility_moves_return_block_and_preserves_state(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256, "PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before_states: list[tuple[tuple[int, ...], bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        header_before = read_pe_header(target)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        original_function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        before_states = [
            _emulate(original_image, text, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in range(16)
        ]

        mutation_pass = CodeMobilityPass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        binary.save()

    mutated_image = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (original, mutated) in enumerate(zip(original_image, mutated_image, strict=True))
        if original != mutated
    }
    moved_block_offset = _TEXT_FILE_OFFSET + _MOVED_BLOCK_RVA - _ENTRY_RVA
    cave_offset = _TEXT_FILE_OFFSET + _CAVE_RVA - _ENTRY_RVA
    expected_changed_offsets = set(range(moved_block_offset, moved_block_offset + _MOVED_BLOCK_SIZE)) | set(
        range(cave_offset, cave_offset + _MOVED_BLOCK_SIZE)
    )

    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_architecture = reopened.get_arch_info()
        reopened_text = next(section for section in reopened.get_sections() if section.get("name") == ".text")
        after_states = [
            _emulate(mutated_image, reopened_text, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in range(16)
        ]

    checks = {
        "pinned PE ARMNT fixture": hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256,
        "ARMNT Thumb target and declared support": architecture["format"] == "PE32"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _ARMNT_BITS
        and header_before is not None
        and header_before["machine"] == _ARMNT_MACHINE
        and support.supports("PE", "arm"),
        "one terminal block moved into the known NOP cave": original_function["size"] == _ENTRY_FUNCTION_SIZE
        and result["blocks_moved"] == 1
        and len(records) == 1
        and pe_rva(records[0]["start_address"], _IMAGE_BASE) == _MOVED_BLOCK_RVA
        and pe_rva(records[0]["metadata"]["cave_address"], _IMAGE_BASE) == _CAVE_RVA
        and records[0]["metadata"]["architecture_mode"] == "Thumb"
        and records[0]["mutated_bytes"] == "02e000bf",
        "writes are confined to the block trampoline and NOP cave": changed_offsets == expected_changed_offsets
        and len(original_image) == len(mutated_image)
        and original_image[:_TEXT_FILE_OFFSET] == mutated_image[:_TEXT_FILE_OFFSET],
        "PE ARMNT identity and .text layout survive reopening": reopened_architecture["format"] == "PE32"
        and reopened_architecture["bits"] == _ARMNT_BITS
        and (read_pe_header(target) or {}).get("machine") == _ARMNT_MACHINE
        and reopened_text["paddr"] == text["paddr"]
        and reopened_text["size"] == text["size"],
        "R0-R12, SP, LR, PC, CPSR, and stack match under Unicorn": before_states == after_states
        and all(state[0][0] == _EXPECTED_RETURN_VALUE for state in after_states),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_pe_armnt_thumb_code_mobility_rejects_pc_relative_return_block_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        expect(binary.write_bytes(pe_va(_MOVED_BLOCK_RVA, _IMAGE_BASE), bytes.fromhex("0048")))  # ldr r0, [pc, #0]
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        target.read_bytes() == before and result["blocks_moved"] == 0 and not records,
        {"result": result, "records": [record.to_dict() for record in records]},
    )


@pytest.mark.integration
def test_pe_armnt_thumb_code_mobility_rejects_dll_images_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header = read_pe_header(target)
    if header is None:
        raise AssertionError("fixture PE header could not be read")
    image = bytearray(target.read_bytes())
    characteristics_offset = int(header["pe_offset"]) + 4 + 18
    characteristics = int.from_bytes(image[characteristics_offset : characteristics_offset + 2], "little")
    image[characteristics_offset : characteristics_offset + 2] = (characteristics | 0x2000).to_bytes(2, "little")
    target.write_bytes(image)

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass(_ENGINE_CONFIG).apply(binary)
        binary.save()

    expect(target.read_bytes() == before and result["blocks_moved"] == 0, result)
