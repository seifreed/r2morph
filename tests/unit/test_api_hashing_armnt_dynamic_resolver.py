"""Execution tests for Windows ARMNT's PEB-based API hash resolver."""

from __future__ import annotations

import pytest

pytest.importorskip("unicorn")
import unicorn

pytest.importorskip("capstone")
import capstone
from unicorn.arm_const import (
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
    UC_ARM_REG_SP,
)

from r2morph.mutations.api_hashing_armnt_resolver import assemble_pe_armnt_resolver
from r2morph.mutations.api_hashing_hashes import HASH_ALGORITHMS
from tests.utils.assertions import expect

_TEB = 0x10000
_PEB = 0x11000
_LDR = 0x12000
_ENTRY0 = 0x13000
_ENTRY1 = 0x13100
_MODULE0 = 0x400000
_MODULE1 = 0x500000
_MODULE_SIZE = 0x4000
_STUB = 0x200000
_FALLBACK = 0x600000
_STACK = 0x700000
_RETURN = 0x710000
_REBASED_STUB = 0x800000
_REBASED_FALLBACK = 0xC00000
_API_NAME = "CreateFileA"
_ARGUMENTS = (10, 20, 30, 40)
_NONVOLATILE = (0x4444, 0x5555, 0x6666, 0x7777, 0x8888, 0x9999, 0xAAAA, 0xBBBB)
_FALLBACK_RESULT = 0x33
_KERNELBASE_RESULT = 0x55
_ARMNT_CAVE_LIMIT = 512
_ALGORITHM_NAMES = tuple(sorted(HASH_ALGORITHMS))


def _put(machine: unicorn.Uc, address: int, value: int, size: int) -> None:
    machine.mem_write(address, value.to_bytes(size, "little"))


def _write_module_name(machine: unicorn.Uc, link: int, name: str) -> None:
    encoded = name.encode("utf-16le")
    name_pointer = link + 0x80
    _put(machine, link + 0x24, len(encoded), 2)
    _put(machine, link + 0x26, len(encoded), 2)
    _put(machine, link + 0x28, name_pointer, 4)
    machine.mem_write(name_pointer, encoded)


def _write_module(
    machine: unicorn.Uc,
    base: int,
    *,
    forwarder: bool = False,
    target_result: int | None = None,
) -> None:
    _put(machine, base + 0x3C, 0x100, 4)
    _put(machine, base + 0x100 + 0x78, 0x500, 4)
    _put(machine, base + 0x100 + 0x7C, 0x300, 4)
    export = base + 0x500
    _put(machine, export + 0x14, 1, 4)
    _put(machine, export + 0x18, 1, 4)
    _put(machine, export + 0x1C, 0x600, 4)
    _put(machine, export + 0x20, 0x620, 4)
    _put(machine, export + 0x24, 0x640, 4)
    _put(machine, base + 0x600, 0x750 if forwarder else 0x1000, 4)
    _put(machine, base + 0x620, 0x700, 4)
    _put(machine, base + 0x640, 0, 2)
    machine.mem_write(base + 0x700, _API_NAME.encode("ascii") + b"\0")
    if forwarder:
        machine.mem_write(base + 0x750, b"KERNELBASE.CreateFileA\0")
    elif target_result is not None:
        # movs r0, #imm; bx lr
        machine.mem_write(base + 0x1000, bytes((target_result, 0x20, 0x70, 0x47)))
    else:
        # adds r0, r0, r1; bx lr, preserving the original argument contract.
        machine.mem_write(base + 0x1000, bytes.fromhex("40187047"))


def _build_machine(  # noqa: PLR0913
    stub: bytes,
    *,
    stub_address: int = _STUB,
    fallback_address: int = _FALLBACK,
    second_module: bool = True,
    forwarder: bool = False,
    duplicate_export: bool = False,
) -> unicorn.Uc:
    machine = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    machine.mem_map(_TEB, 0x10000, unicorn.UC_PROT_ALL)
    machine.mem_map(_MODULE0, _MODULE_SIZE, unicorn.UC_PROT_ALL)
    if second_module:
        machine.mem_map(_MODULE1, _MODULE_SIZE, unicorn.UC_PROT_ALL)
    machine.mem_map(stub_address & ~0xFFF, 0x3000, unicorn.UC_PROT_ALL)
    machine.mem_map(fallback_address, 0x1000, unicorn.UC_PROT_ALL)
    machine.mem_map(_STACK, 0x4000, unicorn.UC_PROT_ALL)
    machine.mem_map(_RETURN, 0x1000, unicorn.UC_PROT_ALL)
    machine.mem_write(stub_address, stub)

    disassembler = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    tpidr_read = False

    def provide_arm_teb(uc: unicorn.Uc, address: int, size: int, _data: object) -> None:
        nonlocal tpidr_read
        instruction = next(disassembler.disasm(bytes(uc.mem_read(address, size)), address), None)
        if instruction is not None and instruction.mnemonic == "mrc" and "c13, c0, #2" in instruction.op_str:
            tpidr_read = True
        elif tpidr_read:
            uc.reg_write(UC_ARM_REG_R0, _TEB)
            tpidr_read = False

    machine.hook_add(unicorn.UC_HOOK_CODE, provide_arm_teb)
    _put(machine, _TEB + 0x30, _PEB, 4)
    _put(machine, _PEB + 0x0C, _LDR, 4)
    list_head = _LDR + 0x14
    link0 = _ENTRY0 + 0x08
    link1 = _ENTRY1 + 0x08
    _put(machine, list_head, link0, 4)
    _put(machine, link0, link1 if second_module else list_head, 4)
    if second_module:
        _put(machine, link1, list_head, 4)
    _put(machine, link0 + 0x10, _MODULE0, 4)
    _write_module_name(machine, link0, "KERNEL32.DLL")
    _write_module(machine, _MODULE0, forwarder=forwarder)
    if second_module:
        _put(machine, link1 + 0x10, _MODULE1, 4)
        _write_module_name(machine, link1, "KERNELBASE.DLL")
        _write_module(
            machine,
            _MODULE1,
            target_result=_KERNELBASE_RESULT if duplicate_export else None,
        )
    # Fallback thunk equivalent: preserve and consume the original call arguments.
    machine.mem_write(fallback_address, bytes.fromhex("40187047"))

    machine.reg_write(UC_ARM_REG_SP, _STACK + 0x3FF8)
    machine.reg_write(UC_ARM_REG_LR, _RETURN | 1)
    for register, value in zip(
        (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), _ARGUMENTS, strict=True
    ):
        machine.reg_write(register, value)
    for register, value in zip(
        (
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R6,
            UC_ARM_REG_R7,
            UC_ARM_REG_R8,
            UC_ARM_REG_R9,
            UC_ARM_REG_R10,
            UC_ARM_REG_R11,
        ),
        _NONVOLATILE,
        strict=True,
    ):
        machine.reg_write(register, value)
    return machine


@pytest.mark.parametrize("algorithm", _ALGORITHM_NAMES)
def test_armnt_resolver_selects_module_and_preserves_nonvolatile_registers(algorithm: str) -> None:
    hash_value = HASH_ALGORITHMS[algorithm](_API_NAME)
    stub = assemble_pe_armnt_resolver(hash_value, algorithm, "kernel32.dll", _FALLBACK, _STUB)
    expect(len(stub) <= _ARMNT_CAVE_LIMIT, len(stub))
    machine = _build_machine(stub)

    machine.emu_start(_STUB | 1, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(UC_ARM_REG_R0) == sum(_ARGUMENTS[:2]), machine.reg_read(UC_ARM_REG_R0))
    for register, value in zip(
        (
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R6,
            UC_ARM_REG_R7,
            UC_ARM_REG_R8,
            UC_ARM_REG_R9,
            UC_ARM_REG_R10,
            UC_ARM_REG_R11,
        ),
        _NONVOLATILE,
        strict=True,
    ):
        expect(machine.reg_read(register) == value)


def test_armnt_forwarded_export_uses_original_loader_resolved_target() -> None:
    hash_value = HASH_ALGORITHMS["ror13"](_API_NAME)
    stub = assemble_pe_armnt_resolver(hash_value, "ror13", "kernel32.dll", _MODULE1 + 0x1000, _STUB)
    machine = _build_machine(stub, forwarder=True)

    machine.emu_start(_STUB | 1, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(UC_ARM_REG_R0) == sum(_ARGUMENTS[:2]))


@pytest.mark.parametrize("algorithm", _ALGORITHM_NAMES)
def test_armnt_duplicate_export_names_use_the_requested_module(algorithm: str) -> None:
    hash_value = HASH_ALGORITHMS[algorithm](_API_NAME)
    stub = assemble_pe_armnt_resolver(hash_value, algorithm, "kernelbase.dll", _FALLBACK, _STUB)
    machine = _build_machine(stub, duplicate_export=True)

    machine.emu_start(_STUB | 1, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(UC_ARM_REG_R0) == _KERNELBASE_RESULT)


def test_armnt_missing_hash_falls_back_to_the_original_import() -> None:
    missing_hash = HASH_ALGORITHMS["ror13"]("DefinitelyMissing")
    stub = assemble_pe_armnt_resolver(missing_hash, "ror13", "kernel32.dll", _FALLBACK, _STUB)
    machine = _build_machine(stub)

    machine.emu_start(_STUB | 1, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(UC_ARM_REG_R0) == sum(_ARGUMENTS[:2]))


def test_armnt_fallback_relative_to_cave_survives_image_rebase() -> None:
    preferred_cave = _STUB + 2
    preferred_fallback = _FALLBACK
    actual_cave = _REBASED_STUB + 2
    actual_fallback = _REBASED_FALLBACK
    missing_hash = HASH_ALGORITHMS["ror13"]("DefinitelyMissing")
    stub = assemble_pe_armnt_resolver(missing_hash, "ror13", "kernel32.dll", preferred_fallback, preferred_cave)
    machine = _build_machine(stub, stub_address=actual_cave, fallback_address=actual_fallback)

    machine.emu_start(actual_cave | 1, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(UC_ARM_REG_R0) == sum(_ARGUMENTS[:2]))


