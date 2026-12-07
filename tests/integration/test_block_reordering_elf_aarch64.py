from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass, _elf_arm64_text_range_if_safe
from tests.utils.assertions import expect

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_FIXTURE = _FIXTURE_DIR / "block_reordering_elf_aarch64"
_FIXTURE_SHA256 = "618507191f2833a0dea0d3f7ac105e51be23bc328a2b18acb54d26c564b4eb56"
_CODE = 0x1000
_STOP = 0x4000
_PAGE = 0x1000
_SIZE = 32
_PT_GNU_STACK = 0x6474E551
_PT_GNU_EH_FRAME = 0x6474E550


def _run_arm64_function(code: bytes, value: int, nzcv: int) -> tuple[object, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE, 3 * _PAGE)
    emulator.mem_write(_CODE, code)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x1000 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _CODE + 3 * _PAGE - 16)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_CODE, _STOP, count=256)
    result = (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
    )
    emulator.emu_stop()
    return result


@pytest.mark.integration
def test_elf_aarch64_block_reordering_preserves_full_emulated_state(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = binary.get_functions()
        expect(functions and functions[0]["size"] == _SIZE)
        address = int(functions[0]["addr"])
        original = binary.read_bytes(address, _SIZE)
        before_states = [
            _run_arm64_function(original, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in (0, 0xF0000000)
        ]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(address, _SIZE)
        after_states = [
            _run_arm64_function(mutated, value, flags)
            for value in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in (0, 0xF0000000)
        ]
        expect(mutation_pass.get_support().supports("ELF", "arm64"))
        expect(result["mutations_applied"] == 1 and mutated != original, result)
        expect(before_states == after_states, "ELF AArch64 reordering changed machine state")
        expect([state[0][0] for state in after_states[::2]] == [0x22, 0x12, 0x80000010, 0x10])
    changed = {
        index
        for index, (before, after) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before != after
    }
    expect(changed and changed <= set(range(4096, 4096 + _SIZE)), changed)


@pytest.mark.integration
def test_elf_aarch64_partial_write_failure_restores_original_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        address = int(function["addr"])
        original = binary.read_bytes(address, _SIZE)
        real_write = binary.write_bytes
        failed_once = False

        def partial_write(address_to_write: int, data: bytes) -> bool:
            nonlocal failed_once
            if address_to_write == address and data != original and not failed_once:
                failed_once = True
                expect(real_write(address_to_write, data[:16]))
                return False
            return real_write(address_to_write, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(failed_once)
        expect(result["mutations_applied"] == 0, result)
        expect(binary.read_bytes(address, _SIZE) == original)
    expect(target.read_bytes() == before)


@pytest.mark.parametrize("unsafe_kind", ("dynamic", "relocation", "unwind", "page_alias", "alignment"))
@pytest.mark.integration
def test_elf_aarch64_unsafe_metadata_is_rejected_without_writes(unsafe_kind: str, tmp_path: Path) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    if unsafe_kind == "dynamic":
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        load_header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == 1
        )
        struct.pack_into("<I", image, load_header, 2)
    elif unsafe_kind == "relocation":
        section_offset = struct.unpack_from("<Q", image, 40)[0]
        section_size, section_count = struct.unpack_from("<HH", image, 58)
        comment_header = next(
            section_offset + index * section_size
            for index in range(section_count)
            if struct.unpack_from("<I", image, section_offset + index * section_size + 4)[0] == 1
            and struct.unpack_from("<Q", image, section_offset + index * section_size + 32)[0] > 0
            and index > 1
        )
        struct.pack_into("<I", image, comment_header + 4, 4)  # SHT_RELA
    elif unsafe_kind == "unwind":
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == _PT_GNU_STACK
        )
        struct.pack_into("<I", image, header, _PT_GNU_EH_FRAME)
    else:
        program_offset = struct.unpack_from("<Q", image, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 54)
        stack_header = next(
            program_offset + index * program_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == _PT_GNU_STACK
        )
        text_offset = 4096
        text_address = 0x11000
        if unsafe_kind == "page_alias":
            struct.pack_into(
                "<IIQQQQQQ",
                image,
                stack_header,
                1,
                5,
                (text_offset & ~0xFFF) + 0xCC,
                (text_address & ~0xFFF) + 0x100000 + 0xCC,
                0,
                1,
                1,
                0x1000,
            )
        else:
            load_header = next(
                program_offset + index * program_size
                for index in range(program_count)
                if struct.unpack_from("<I", image, program_offset + index * program_size)[0] == 1
            )
            struct.pack_into("<Q", image, load_header + 48, 3)
    target = tmp_path / _FIXTURE.name
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        expect(_elf_arm64_text_range_if_safe(binary) is None)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == before, f"unsafe {unsafe_kind} ELF was modified")
