"""Real ELF coverage for the emulator's AVX2 packing fallback."""

from __future__ import annotations

import pytest

from tests.integration.elf_emulator import (
    _VEX128_OPCODE_EXTRACT,
    _VEX256_OPCODE_EXTRACTI128,
    _VEX256_VMOVDQA_RIP_RELATIVE_LENGTH,
    _VEX_EXTRACT_REGISTER_LENGTH,
    _emulate_unsupported_avx_instruction,
    _unicorn,
    _x86_const,
)
from tests.utils.assertions import expect

pytestmark = pytest.mark.integration

_CODE_ADDRESS = 0x1000
_DATA_ADDRESS = 0x2000
_INSTRUCTION_LENGTH = 9
_SOURCE_VALUES = (1, 2, 3, 4, -1, 65535, 65536, 70000)
_MEMORY_VALUES = (5, 6, 7, 8, 9, 10, 11, 12)
_EXPECTED_VALUES = (1, 2, 3, 4, 5, 6, 7, 8, 0, 65535, 65535, 65535, 9, 10, 11, 12)
_YMM_SIZE_BYTES = 32
_VPUNPCKLDQ_INSTRUCTION_LENGTH = 4


def test_vpackusdw_memory_operand_emulation_preserves_saturation_and_lanes() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.mem_write(_DATA_ADDRESS, b"".join(value.to_bytes(4, "little", signed=True) for value in _MEMORY_VALUES))
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(
        _x86_const.UC_X86_REG_YMM0,
        int.from_bytes(b"".join(value.to_bytes(4, "little", signed=True) for value in _SOURCE_VALUES), "little"),
    )
    displacement = _DATA_ADDRESS - (_CODE_ADDRESS + _INSTRUCTION_LENGTH)
    instruction = b"\xc4\xe2\x7d\x2b\x15" + displacement.to_bytes(4, "little", signed=True)
    emulator.mem_write(_CODE_ADDRESS, instruction)

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM2).to_bytes(32, "little")
    expected = b"".join(value.to_bytes(2, "little") for value in _EXPECTED_VALUES)

    expect(
        instruction_length == _INSTRUCTION_LENGTH and result == expected,
        f"VPACKUSDW emulator mismatch: {instruction_length=}, {result.hex()=}, {expected.hex()=}",
    )


def test_vmovdqa_ymm_rip_relative_load_preserves_all_bytes() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    expected = bytes(range(_YMM_SIZE_BYTES))
    emulator.mem_write(_DATA_ADDRESS, expected)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    displacement = _DATA_ADDRESS - (_CODE_ADDRESS + _VEX256_VMOVDQA_RIP_RELATIVE_LENGTH)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfd\x6f\x0d" + displacement.to_bytes(4, "little", signed=True))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM1).to_bytes(_YMM_SIZE_BYTES, "little")

    expect(
        instruction_length == _VEX256_VMOVDQA_RIP_RELATIVE_LENGTH and result == expected,
        f"VMOVDQA emulation mismatch: {instruction_length=}",
    )


def test_vmovdqa_ymm_rip_relative_load_rejects_misaligned_data() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    displacement = _DATA_ADDRESS + 1 - (_CODE_ADDRESS + _VEX256_VMOVDQA_RIP_RELATIVE_LENGTH)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfd\x6f\x0d" + displacement.to_bytes(4, "little", signed=True))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)

    expect(instruction_length is None, "VMOVDQA emulator accepted an unaligned memory operand")


def test_vpunpckldq_ymm_register_emulation_preserves_lane_order() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    source_one = tuple(0x1000 + index for index in range(8))
    source_two = tuple(0x2000 + index for index in range(8))
    emulator.reg_write(
        _x86_const.UC_X86_REG_YMM1, int.from_bytes(b"".join(v.to_bytes(4, "little") for v in source_one), "little")
    )
    emulator.reg_write(
        _x86_const.UC_X86_REG_YMM2, int.from_bytes(b"".join(v.to_bytes(4, "little") for v in source_two), "little")
    )
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xf5\x62\xc2")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    actual = tuple(
        int.from_bytes(
            emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")[offset : offset + 4],
            "little",
        )
        for offset in range(0, _YMM_SIZE_BYTES, 4)
    )
    expected = (
        source_one[0],
        source_two[0],
        source_one[1],
        source_two[1],
        source_one[4],
        source_two[4],
        source_one[5],
        source_two[5],
    )

    expect(
        instruction_length == _VPUNPCKLDQ_INSTRUCTION_LENGTH and actual == expected,
        f"VPUNPCKLDQ lane mismatch: {actual=}, {expected=}",
    )


@pytest.mark.parametrize("opcode", (_VEX128_OPCODE_EXTRACT, _VEX256_OPCODE_EXTRACTI128))
def test_vextract_register_emulation_selects_upper_lane_and_zeros_high(opcode: int) -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    source = bytes(range(_YMM_SIZE_BYTES))
    emulator.reg_write(_x86_const.UC_X86_REG_YMM0, int.from_bytes(source, "little"))
    emulator.reg_write(_x86_const.UC_X86_REG_YMM3, (1 << (_YMM_SIZE_BYTES * 8)) - 1)
    emulator.mem_write(_CODE_ADDRESS, bytes((0xC4, 0xE3, 0x7D, opcode, 0xC3, 0x01)))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM3).to_bytes(_YMM_SIZE_BYTES, "little")

    expect(
        instruction_length == _VEX_EXTRACT_REGISTER_LENGTH and result == source[16:] + bytes(16),
        f"VEXTRACT mismatch for opcode {opcode:#x}: {instruction_length=}, {result.hex()=}",
    )
