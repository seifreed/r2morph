"""Bounded PE32 ARMNT API hashing, checked against an imported call in Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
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
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "7a03a1f45b4b6fbbcffdce47b75ff4a4a08e9994d51356bb0a3574e7befff26c"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_IMPORT_STUB = 0x500000
_IMPORT_IAT_RVA = 0x2030
_RETURN_SENTINEL = 0x600000
_CALL_RVA = 0x1000
_CAVE_RVA = 0x100A
_GUARD_RVA = 0x1008
_MACHINE_ARMNT = 0x1C4
_REGISTERS = (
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
    UC_ARM_REG_CPSR,
)


def _emulate(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, ...]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") in {".text", ".rdata", ".reloc"}:
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_IMPORT_STUB, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMPORT_STUB, b"\x2a\x20\x70\x47")  # movs r0, #42; bx lr
    emulator.mem_write(_IMAGE_BASE + _IMPORT_IAT_RVA, (_IMPORT_STUB | 1).to_bytes(4, "little"))
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


def test_pe_armnt_thumb_api_hashing_preserves_imported_call_observables(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "API hashing PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_header = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        original = _emulate(source, sections)
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        mutated_state = _emulate(mutated, reopened.get_sections())
    changed = {index for index, (before, after) in enumerate(zip(source, mutated, strict=True)) if before != after}
    text_file_offset = 0x400  # .text starts at RVA 0x1000 and file offset 0x400 in this linked fixture.
    expected_regions = set(range(text_file_offset + _CALL_RVA - 0x1000, text_file_offset + _CALL_RVA - 0x1000 + 4))
    expected_regions.update(range(text_file_offset + _CAVE_RVA - 0x1000, text_file_offset + _CAVE_RVA - 0x1000 + 12))
    expect(
        original_header is not None
        and original_header["machine"] == _MACHINE_ARMNT
        and result["imports_hashed"] == 1
        and result["architecture"] == "armnt"
        and len(records) == 1
        and pe_rva(int(records[0]["metadata"]["patched_call_sites"][0]["address"], 16), _IMAGE_BASE) == _CALL_RVA
        and original == mutated_state
        and changed
        and changed <= expected_regions,
        f"PE ARMNT API hashing changed import behavior or wrote outside the call and cave: {result!r}, {records!r}",
    )


def test_pe_armnt_thumb_api_hashing_rejects_unproven_cave_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    source[0x400 + _GUARD_RVA - 0x1000 : 0x400 + _GUARD_RVA - 0x1000 + 2] = b"\x00\xbf"
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0 and target.read_bytes() == source, "unverified Thumb cave was modified")
