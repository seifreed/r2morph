from __future__ import annotations

import pytest

pytest.importorskip("unicorn")
import unicorn
from unicorn import x86_const

from r2morph.mutations.api_hashing_elf_x64_dispatch import build_elf_x64_hash_dispatcher
from tests.utils.assertions import expect

_CAVE = 0x100000
_TARGET0 = 0x200000
_TARGET1 = 0x200100
_STACK = 0x300000
_RETURN = 0x400000


def test_elf_x64_dispatcher_resolves_hash_to_plt_and_preserves_call_state() -> None:
    code, entries = build_elf_x64_hash_dispatcher(
        _CAVE,
        [(0x12345678, _TARGET0), (0x87654321, _TARGET1)],
    )
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    for address in (_CAVE, _TARGET0, _STACK, _RETURN):
        machine.mem_map(address, 0x1000, unicorn.UC_PROT_ALL)
    machine.mem_write(_CAVE, code)
    machine.mem_write(_TARGET0, b"\xb8\x34\x12\x00\x00\xc3")
    machine.mem_write(_TARGET1, b"\xb8\x78\x56\x00\x00\xc3")

    observations: list[tuple[int, int, int, int, int, int, int, int]] = []

    def observe_call_target(uc: object, address: int, _size: int, _data: object) -> None:
        if address in {_TARGET0, _TARGET1}:
            observations.append(
                (
                    address,
                    uc.reg_read(x86_const.UC_X86_REG_RAX) & 0xFF,
                    uc.reg_read(x86_const.UC_X86_REG_RDI),
                    uc.reg_read(x86_const.UC_X86_REG_RSI),
                    uc.reg_read(x86_const.UC_X86_REG_RDX),
                    uc.reg_read(x86_const.UC_X86_REG_RCX),
                    uc.reg_read(x86_const.UC_X86_REG_R8),
                    uc.reg_read(x86_const.UC_X86_REG_R9),
                )
            )

    machine.hook_add(unicorn.UC_HOOK_CODE, observe_call_target)
    for entry_address, expected_target in zip(entries, (_TARGET0, _TARGET1), strict=True):
        stack = _STACK + 0x800
        machine.reg_write(x86_const.UC_X86_REG_RSP, stack)
        machine.mem_write(stack, _RETURN.to_bytes(8, "little"))
        machine.reg_write(x86_const.UC_X86_REG_RAX, 3)
        machine.reg_write(x86_const.UC_X86_REG_RDI, 11)
        machine.reg_write(x86_const.UC_X86_REG_RSI, 22)
        machine.reg_write(x86_const.UC_X86_REG_RDX, 33)
        machine.reg_write(x86_const.UC_X86_REG_RCX, 44)
        machine.reg_write(x86_const.UC_X86_REG_R8, 55)
        machine.reg_write(x86_const.UC_X86_REG_R9, 66)
        machine.emu_start(entry_address, _RETURN, count=100)
        expect(machine.reg_read(x86_const.UC_X86_REG_RIP) == _RETURN)
        expect(machine.reg_read(x86_const.UC_X86_REG_RAX) == (0x1234 if expected_target == _TARGET0 else 0x5678))

    expect(
        observations
        == [
            (_TARGET0, 3, 11, 22, 33, 44, 55, 66),
            (_TARGET1, 3, 11, 22, 33, 44, 55, 66),
        ]
    )


def test_elf_x64_dispatcher_rejects_hash_collisions() -> None:
    with pytest.raises(ValueError, match="hash collisions"):
        build_elf_x64_hash_dispatcher(_CAVE, [(0x1234, _TARGET0), (0x1234, _TARGET1)])
