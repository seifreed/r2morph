"""Small Unicorn runner for file-backed Mach-O i386 function fixtures."""

from __future__ import annotations

from itertools import product
from typing import Any

import pytest

unicorn = pytest.importorskip("unicorn")
_x86 = pytest.importorskip("unicorn.x86_const")

_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_SIZE = 0x1000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8C5  # CF, PF, ZF, SF, and OF are defined by the fixture instructions.


def independent_eflags_states() -> tuple[int, ...]:
    """Return 16 pairwise-independent initial combinations of CF/PF/ZF/SF/OF."""
    # Enumerate four bits and set OF to their parity. Every pair of status
    # flags then spans all four combinations without depending on AF, which
    # some instructions leave undefined.
    return tuple(
        0x202 | carry | (parity << 2) | (zero << 6) | (sign << 7) | ((carry ^ parity ^ zero ^ sign) << 11)
        for carry, parity, zero, sign in product((0, 1), repeat=4)
    )


def emulate_macho_x86_function(code: bytes, *, eax: int = 0x12345678, eflags: int = 0x202) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    return_address = _CODE_BASE + len(code)
    initial_esp = _STACK_TOP - 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    for register, value in (
        (_x86.UC_X86_REG_EAX, eax),
        (_x86.UC_X86_REG_EBP, 0x11111111),
        (_x86.UC_X86_REG_EBX, 0x22222222),
        (_x86.UC_X86_REG_ECX, 0x33333333),
        (_x86.UC_X86_REG_EDX, 0x44444444),
        (_x86.UC_X86_REG_ESI, 0x55555555),
        (_x86.UC_X86_REG_EDI, 0x66666666),
        (_x86.UC_X86_REG_ESP, initial_esp),
        (_x86.UC_X86_REG_EFLAGS, eflags),
    ):
        emulator.reg_write(register, value)

    emulator.emu_start(_CODE_BASE, return_address, count=128)
    final_eip = emulator.reg_read(_x86.UC_X86_REG_EIP)
    if final_eip != return_address:
        raise AssertionError(f"fixture returned to 0x{final_eip:x}, expected 0x{return_address:x}")

    return (
        final_eip,
        *(
            emulator.reg_read(register)
            for register in (
                _x86.UC_X86_REG_EAX,
                _x86.UC_X86_REG_EBP,
                _x86.UC_X86_REG_EBX,
                _x86.UC_X86_REG_ECX,
                _x86.UC_X86_REG_EDX,
                _x86.UC_X86_REG_ESI,
                _x86.UC_X86_REG_EDI,
                _x86.UC_X86_REG_ESP,
            )
        ),
        emulator.reg_read(_x86.UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
        int.from_bytes(emulator.mem_read(_STACK_TOP - 8, 12), "little"),
    )
