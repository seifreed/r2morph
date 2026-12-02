"""Real ELF coverage for the emulator's AVX2 packing fallback."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from tests.integration.elf_emulator import (
    _STACK_BASE,
    _STACK_SIZE,
    _STACK_TOP,
    _VEX128_OPCODE_EXTRACT,
    _VEX256_OPCODE_EXTRACTI128,
    _VEX256_RIP_RELATIVE_LOAD_LENGTH,
    _VEX_EXTRACT_REGISTER_LENGTH,
    _emulate_unsupported_avx_instruction,
    _emulate_vex128_unpack,
    _initialize_process_stack,
    _unicorn,
    _x86_const,
    emulate_exit_code,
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
_ELF_ENTRY_OFFSET = 0x18
_ELF_PROGRAM_HEADER_OFFSET = 0x20
_ELF_PROGRAM_HEADER_ENTRY_SIZE_OFFSET = 0x36
_ELF_PROGRAM_HEADER_COUNT_OFFSET = 0x38
_ELF_PT_LOAD = 1
_INVALID_INSTRUCTION = b"\x0f\x0b"
_VEX256_UNPACK_FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/dataset/elf_vm_vex256_unpack_x86_64"
_VEX256_TEST_RIP_LOAD_LENGTH = 8
_VEX256_TEST_INSTRUCTION_LENGTH = 5
_VEX256_TEST_MEMORY_STORE_LENGTH = 6
_VEX128_TEST_INSERT_LENGTH = 6


@pytest.mark.parametrize(
    ("instruction", "vector_register", "base_register", "is_store", "expected_length"),
    (
        (b"\xc5\xfc\x10\x00", _x86_const.UC_X86_REG_YMM0, _x86_const.UC_X86_REG_RAX, False, 4),
        (b"\xc5\xfc\x11\x00", _x86_const.UC_X86_REG_YMM0, _x86_const.UC_X86_REG_RAX, True, 4),
        (b"\xc4\xc1\x7c\x10\x00", _x86_const.UC_X86_REG_YMM0, _x86_const.UC_X86_REG_R8, False, 5),
        (b"\xc4\xc1\x7c\x11\x00", _x86_const.UC_X86_REG_YMM0, _x86_const.UC_X86_REG_R8, True, 5),
    ),
)
def test_vmovups_ymm_memory_forms_preserve_all_bytes(
    instruction: bytes,
    vector_register: int,
    base_register: int,
    is_store: bool,
    expected_length: int,
) -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(base_register, _DATA_ADDRESS + 0x100)
    expected = bytes(range(_YMM_SIZE_BYTES))
    if is_store:
        emulator.reg_write(vector_register, int.from_bytes(expected, "little"))
    else:
        emulator.mem_write(_DATA_ADDRESS + 0x100, expected)
    emulator.mem_write(_CODE_ADDRESS, instruction)

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = (
        bytes(emulator.mem_read(_DATA_ADDRESS + 0x100, _YMM_SIZE_BYTES))
        if is_store
        else emulator.reg_read(vector_register).to_bytes(_YMM_SIZE_BYTES, "little")
    )

    expect(
        instruction_length == expected_length and result == expected,
        f"VMOVUPS emulation mismatch: {instruction_length=}, {is_store=}",
    )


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
    displacement = _DATA_ADDRESS - (_CODE_ADDRESS + _VEX256_RIP_RELATIVE_LOAD_LENGTH)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfd\x6f\x0d" + displacement.to_bytes(4, "little", signed=True))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM1).to_bytes(_YMM_SIZE_BYTES, "little")

    expect(
        instruction_length == _VEX256_RIP_RELATIVE_LOAD_LENGTH and result == expected,
        f"VMOVDQA emulation mismatch: {instruction_length=}",
    )


def test_vmovdqa_ymm_rip_relative_load_rejects_misaligned_data() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    displacement = _DATA_ADDRESS + 1 - (_CODE_ADDRESS + _VEX256_RIP_RELATIVE_LOAD_LENGTH)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfd\x6f\x0d" + displacement.to_bytes(4, "little", signed=True))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)

    expect(instruction_length is None, "VMOVDQA emulator accepted an unaligned memory operand")


def test_vmovaps_ymm_rip_relative_load_preserves_all_bytes() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    expected = bytes(reversed(range(_YMM_SIZE_BYTES)))
    emulator.mem_write(_DATA_ADDRESS, expected)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    displacement = _DATA_ADDRESS - (_CODE_ADDRESS + _VEX256_RIP_RELATIVE_LOAD_LENGTH)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfc\x28\x05" + displacement.to_bytes(4, "little", signed=True))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")

    expect(
        instruction_length == _VEX256_TEST_RIP_LOAD_LENGTH and result == expected,
        f"VMOVAPS emulation mismatch: {instruction_length=}",
    )


def test_vpbroadcastb_ymm_register_repeats_low_byte() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_XMM0, 0x1234_5678_90AB_CDEF)
    emulator.mem_write(_CODE_ADDRESS, b"\xc4\xe2\x7d\x78\xc0")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0)

    expect(
        instruction_length == _VEX256_TEST_INSTRUCTION_LENGTH
        and result == int.from_bytes(bytes((0xEF,)) * 32, "little"),
        "VPBROADCASTB mismatch",
    )


def test_vpbroadcastb_xmm_register_zeros_upper_ymm() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_YMM0, (1 << 256) - 1)
    emulator.reg_write(_x86_const.UC_X86_REG_XMM1, 0x1234_5678_90AB_CDEF)
    emulator.mem_write(_CODE_ADDRESS, b"\xc4\xe2\x79\x78\xc1")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")
    expected = bytes((0xEF,)) * 16 + bytes(16)

    expect(instruction_length == _VEX256_TEST_INSTRUCTION_LENGTH and result == expected, "VPBROADCASTB XMM mismatch")


def test_vmovdqu_ymm_stack_store_writes_all_bytes() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_RSP, _DATA_ADDRESS + 0x100)
    expected = bytes(range(_YMM_SIZE_BYTES))
    emulator.reg_write(_x86_const.UC_X86_REG_YMM2, int.from_bytes(expected, "little"))
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfe\x7f\x54\x24\xe0")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)

    expect(
        instruction_length == _VEX256_TEST_MEMORY_STORE_LENGTH
        and bytes(emulator.mem_read(_DATA_ADDRESS + 0xE0, 32)) == expected,
        f"VMOVDQU store mismatch: {instruction_length=}",
    )


def test_vmovdqu_ymm_memory_load_reads_all_bytes() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_RSI, _DATA_ADDRESS)
    expected = bytes(reversed(range(_YMM_SIZE_BYTES)))
    emulator.mem_write(_DATA_ADDRESS, expected)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfe\x6f\x06")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")

    expect(
        instruction_length == _VPUNPCKLDQ_INSTRUCTION_LENGTH and result == expected,
        f"VMOVDQU load mismatch: {instruction_length=}",
    )


@pytest.mark.parametrize("opcode,is_store", ((0x6F, False), (0x7F, True)))
def test_vmovdqa_ymm_aligned_stack_memory_forms(opcode: int, is_store: bool) -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_RSP, _DATA_ADDRESS + 0x100)
    expected = bytes(range(_YMM_SIZE_BYTES))
    if is_store:
        emulator.reg_write(_x86_const.UC_X86_REG_YMM7, int.from_bytes(expected, "little"))
    else:
        emulator.mem_write(_DATA_ADDRESS + 0x120, expected)
    emulator.mem_write(_CODE_ADDRESS, bytes((0xC5, 0xFD, opcode, 0x7C, 0x24, 0x20)))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = (
        bytes(emulator.mem_read(_DATA_ADDRESS + 0x120, _YMM_SIZE_BYTES))
        if is_store
        else emulator.reg_read(_x86_const.UC_X86_REG_YMM7).to_bytes(_YMM_SIZE_BYTES, "little")
    )

    expect(
        instruction_length == _VEX256_TEST_MEMORY_STORE_LENGTH and result == expected,
        f"VMOVDQA aligned memory operation mismatch: {instruction_length=}, {is_store=}",
    )


def test_vmovdqa_ymm_rejects_misaligned_stack_memory_form() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_RSP, _DATA_ADDRESS + 0x101)
    emulator.reg_write(_x86_const.UC_X86_REG_YMM7, (1 << (_YMM_SIZE_BYTES * 8)) - 1)
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfd\x7f\x7c\x24\x20")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)

    expect(instruction_length is None, "VMOVDQA emulator accepted an unaligned memory operand")


def test_vpshuflw_ymm_shuffles_low_words_in_each_lane() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    source = tuple(range(16))
    source_bytes = b"".join(value.to_bytes(2, "little") for value in source)
    emulator.reg_write(_x86_const.UC_X86_REG_YMM1, int.from_bytes(source_bytes, "little"))
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xff\x70\xc1\x1b")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    actual = tuple(
        int.from_bytes(emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(32, "little")[i : i + 2], "little")
        for i in range(0, 32, 2)
    )
    expected = (3, 2, 1, 0, 4, 5, 6, 7, 11, 10, 9, 8, 12, 13, 14, 15)

    expect(
        instruction_length == _VEX256_TEST_INSTRUCTION_LENGTH and actual == expected,
        f"VPSHUFLW mismatch: {actual=}, {expected=}",
    )


def test_vpshufhw_ymm_shuffles_high_words_in_each_lane() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    source = tuple(range(16))
    source_bytes = b"".join(value.to_bytes(2, "little") for value in source)
    emulator.reg_write(_x86_const.UC_X86_REG_YMM1, int.from_bytes(source_bytes, "little"))
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xfe\x70\xc1\x1b")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")
    actual = tuple(int.from_bytes(result[i : i + 2], "little") for i in range(0, _YMM_SIZE_BYTES, 2))
    expected = (0, 1, 2, 3, 7, 6, 5, 4, 8, 9, 10, 11, 15, 14, 13, 12)

    expect(
        instruction_length == _VEX256_TEST_INSTRUCTION_LENGTH and actual == expected,
        f"VPSHUFHW mismatch: {actual=}, {expected=}",
    )


def test_vpsllvd_xmm_zeroes_large_shifts_and_upper_ymm() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    left = (1, 0x8000_0000, 3, 0xFFFF_FFFF)
    shifts = (0, 1, 32, 31)
    left_bytes = b"".join(value.to_bytes(4, "little") for value in left)
    shift_bytes = b"".join(value.to_bytes(4, "little") for value in shifts)
    emulator.reg_write(_x86_const.UC_X86_REG_XMM1, int.from_bytes(left_bytes, "little"))
    emulator.reg_write(_x86_const.UC_X86_REG_XMM0, int.from_bytes(shift_bytes, "little"))
    emulator.reg_write(_x86_const.UC_X86_REG_YMM2, (1 << 256) - 1)
    emulator.mem_write(_CODE_ADDRESS, b"\xc4\xe2\x71\x47\xd0")

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    actual = emulator.reg_read(_x86_const.UC_X86_REG_YMM2).to_bytes(32, "little")
    expected = b"".join(v.to_bytes(4, "little") for v in (1, 0, 0, 0x8000_0000)) + bytes(16)

    expect(
        instruction_length == _VEX256_TEST_INSTRUCTION_LENGTH and actual == expected,
        f"VPSLLVD mismatch: {actual.hex()=}",
    )


def test_vex2_memory_operand_does_not_read_nonexistent_base_extension() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.mem_map(_DATA_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_RAX, _DATA_ADDRESS)
    emulator.reg_write(_x86_const.UC_X86_REG_R8, _DATA_ADDRESS + 0x100)
    source = (10, 11, 12, 13)
    memory = (20, 21, 22, 23)
    decoy = (30, 31, 32, 33)
    source_bytes = b"".join(value.to_bytes(4, "little") for value in source)
    emulator.reg_write(_x86_const.UC_X86_REG_XMM4, int.from_bytes(source_bytes, "little"))
    emulator.mem_write(_DATA_ADDRESS, b"".join(v.to_bytes(4, "little") for v in memory))
    emulator.mem_write(_DATA_ADDRESS + 0x100, b"".join(v.to_bytes(4, "little") for v in decoy))
    emulator.mem_write(_CODE_ADDRESS, b"\xc5\xd9\x62\x00")

    instruction_length = _emulate_vex128_unpack(emulator, bytes(emulator.mem_read(_CODE_ADDRESS, 15)))
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(32, "little")
    actual = tuple(int.from_bytes(result[i : i + 4], "little") for i in range(0, 16, 4))

    expect(
        instruction_length == _VPUNPCKLDQ_INSTRUCTION_LENGTH and actual == (10, 20, 11, 21),
        f"VEX2 memory source mismatch: {actual=}",
    )


@pytest.mark.parametrize("lane", (0, 1))
def test_vinserti128_register_emulation_replaces_selected_lane(lane: int) -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_CODE_ADDRESS, 0x1000)
    emulator.reg_write(_x86_const.UC_X86_REG_RIP, _CODE_ADDRESS)
    original = bytes((0x11,)) * 16 + bytes((0x22,)) * 16
    inserted = bytes((0x33,)) * 16
    emulator.reg_write(_x86_const.UC_X86_REG_YMM0, int.from_bytes(original, "little"))
    emulator.reg_write(_x86_const.UC_X86_REG_XMM1, int.from_bytes(inserted, "little"))
    emulator.mem_write(_CODE_ADDRESS, bytes((0xC4, 0xE3, 0x7D, 0x38, 0xC1, lane)))

    instruction_length = _emulate_unsupported_avx_instruction(emulator, _CODE_ADDRESS)
    result = emulator.reg_read(_x86_const.UC_X86_REG_YMM0).to_bytes(_YMM_SIZE_BYTES, "little")
    expected = inserted + original[16:] if lane == 0 else original[:16] + inserted

    expect(
        instruction_length == _VEX128_TEST_INSERT_LENGTH and result == expected,
        f"VINSERTI128 lane {lane} mismatch: {result.hex()=}",
    )


def test_linux_initial_stack_contains_arg_env_and_auxv() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)

    _initialize_process_stack(emulator)

    initial_stack = bytes(emulator.mem_read(_STACK_TOP, 12 * 8))
    values = struct.unpack("<12Q", initial_stack)
    argument = _STACK_TOP + 0x100
    random_bytes = _STACK_TOP + 0x110
    expect(
        values == (1, argument, 0, 0, 6, 0x1000, 25, random_bytes, 31, argument, 0, 0)
        and bytes(emulator.mem_read(argument, len(b"r2morph-test\0"))) == b"r2morph-test\0"
        and bytes(emulator.mem_read(random_bytes, 16)) == bytes(range(16))
        and emulator.reg_read(_x86_const.UC_X86_REG_RSP) == _STACK_TOP,
        "Linux process initial stack is incomplete",
    )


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


def test_invalid_instruction_error_records_address_and_opcode(tmp_path: Path) -> None:
    raw = bytearray(_VEX256_UNPACK_FIXTURE.read_bytes())
    entry = struct.unpack_from("<Q", raw, _ELF_ENTRY_OFFSET)[0]
    program_header_offset = struct.unpack_from("<Q", raw, _ELF_PROGRAM_HEADER_OFFSET)[0]
    program_header_size = struct.unpack_from("<H", raw, _ELF_PROGRAM_HEADER_ENTRY_SIZE_OFFSET)[0]
    program_header_count = struct.unpack_from("<H", raw, _ELF_PROGRAM_HEADER_COUNT_OFFSET)[0]
    instruction_offset = None
    for index in range(program_header_count):
        header = program_header_offset + index * program_header_size
        if struct.unpack_from("<I", raw, header)[0] != _ELF_PT_LOAD:
            continue
        file_offset, virtual_address, _, file_size = struct.unpack_from("<QQQQ", raw, header + 8)
        if virtual_address <= entry < virtual_address + file_size:
            instruction_offset = file_offset + entry - virtual_address
            break
    if instruction_offset is None:
        raise AssertionError("ELF entrypoint is not backed by a load segment")
    raw[instruction_offset : instruction_offset + len(_INVALID_INSTRUCTION)] = _INVALID_INSTRUCTION
    invalid_fixture = tmp_path / "invalid-instruction.elf"
    invalid_fixture.write_bytes(raw)

    with pytest.raises(_unicorn.UcError) as captured:
        emulate_exit_code(invalid_fixture)

    expect(
        captured.value.errno == _unicorn.UC_ERR_INSN_INVALID
        and any(
            f"unsupported instruction at 0x{entry:x}" in note and "opcode_prefix=0f0b" in note
            for note in captured.value.__notes__
        ),
        f"invalid instruction diagnostic missing: {captured.value.__notes__}",
    )
