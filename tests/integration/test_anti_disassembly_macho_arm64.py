from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_macho_arm64.o"
_FIXTURE_SHA256 = "4983911905d2adadca94c4c76ad800360791e95d536d5b55d2f2dd3d80b00580"
_ARM64_BITS = 64
_FUNCTION = {"addr": 0, "size": 20, "name": "_anti_disasm_leaf"}
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_PATCH_ADDRESS = 4
_ORIGINAL_BYTES = bytes.fromhex("1f2003d51f2003d5")
_PATCH_BYTES = bytes.fromhex("02000014c0035fd6")
_RETURN_ADDRESS = _CODE_BASE + 0xFFC


def _prime_analysis(binary: Binary) -> None:
    binary.analyze("aaa")
    binary.r2.cmd("af @ 0")
    binary._functions_cache = [_FUNCTION.copy()]


def _run(code: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, 0x1000, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x11)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.emu_start(_CODE_BASE, _RETURN_ADDRESS, count=32)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_preserves_full_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_bytes = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        before = [_run(text_bytes, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        support = mutation_pass.get_support()
        binary.save()

    updated_file = target.read_bytes()
    changed_offsets = {
        index for index, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new
    }
    text_file_offset = int(text["paddr"])
    after = [_run(updated_text, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
    expect(architecture["format"] == "MACH064" and architecture["bits"] == _ARM64_BITS)
    expect(support.supports("Mach-O", "arm64"), support)
    expect(result["total_injections"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == _PATCH_ADDRESS)
    expect(records[0]["original_bytes"] == _ORIGINAL_BYTES.hex())
    expect(records[0]["mutated_bytes"] == _PATCH_BYTES.hex())
    expect(before == after, "the branch-over-decoy changed architectural state")
    expect([state[0][0] for state in after[::16]] == [3, 4, 0x1234567B, 0x100000002])
    expect(changed_offsets == set(range(text_file_offset + _PATCH_ADDRESS, text_file_offset + _PATCH_ADDRESS + 8)))
    expect(len(original_file) == len(updated_file))


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_rejects_non_nop_bytes_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        expect(binary.write_bytes(_PATCH_ADDRESS + 4, bytes.fromhex("e10301aa")))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        result = AntiDisassemblyPass({"probability": 1.0, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "unsupported bytes were modified")


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_rejects_xref_into_decoy_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        binary.r2.cmd("s 0; ax 8")
        expect(binary.r2.cmdj("axtj @ 8"), "fixture must expose an incoming reference to the decoy")
        result = AntiDisassemblyPass({"probability": 1.0, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "referenced decoy bytes were modified")
