"""Bounded ELF ARM32/A32 code virtualization evidence."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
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

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "code_virtualization_elf_arm32_a32.s"
_OBSERVED = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
)
_STOP = 0x50000
_STACK = 0x60000
_PAGE = 0x1000
_PT_GNU_STACK = 0x6474E551
_PT_ARM_EXIDX = 0x70000001


def _build_fixture(path: Path) -> Path:
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("clang is required to build the ELF ARM32 fixture")
    result = run_command(
        [
            compiler,
            "-target",
            "armv7-linux-gnueabihf",
            "-marm",
            "-nostdlib",
            "-static",
            "-fuse-ld=lld",
            "-Wl,-e,_start",
            "-Wl,--image-base=0",
            "-Wl,-Ttext=0x10000",
            "-Wl,-z,max-page-size=4096",
            "-Wl,--build-id=none",
            "-o",
            path,
            _SOURCE,
        ],
        timeout=30,
        capture_output=True,
        text=True,
    )
    expect(result.returncode == 0, {"stdout": result.stdout, "stderr": result.stderr})
    return path


def _emulate(text: bytes, text_address: int, entry: int, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    page_start = text_address & ~(_PAGE - 1)
    page_end = (text_address + len(text) + _PAGE - 1) & ~(_PAGE - 1)
    emulator.mem_map(page_start, page_end - page_start)
    emulator.mem_write(text_address, text)
    emulator.mem_map(_STACK, _PAGE)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _STACK + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP)
    for register, value in zip(_OBSERVED[1:9], range(0x44444444, 0x4444444C), strict=True):
        emulator.reg_write(register, value)
    stack_before = bytes(range(64))
    emulator.mem_write(_STACK + 0x700, stack_before)
    emulator.emu_start(entry, _STOP, count=128)
    return (
        *tuple(emulator.reg_read(register) for register in _OBSERVED),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000030,
        bytes(emulator.mem_read(_STACK + 0x700, len(stack_before))),
    )


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    binary.r2.cmd("af @ 0x10000")
    binary.r2.cmd("af @ 0x1000c")
    binary._functions_cache = None


@pytest.mark.integration
def test_elf_arm32_a32_vm_preview_preserves_leaf_semantics_under_unicorn(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_arm32_a32")
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        expect(
            binary.get_arch_info()
            == {"arch": "arm", "bits": 32, "endian": "little", "format": "ELF32", "machine": "ARM"}
        )
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_address, text_size = int(text["vaddr"]), int(text["size"])
        entry = next(function for function in binary.get_functions() if function.get("name") == "sym.vm_target")
        entry_address = int(entry["addr"])
        original = binary.read_bytes(text_address, text_size)
        before = [
            _emulate(original, text_address, entry_address, flags) for flags in (0, 0x50000000, 0xA0000000, 0xF0000000)
        ]
        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.run(binary)
        mutated = binary.read_bytes(text_address, text_size)
        after = [
            _emulate(mutated, text_address, entry_address, flags) for flags in (0, 0x50000000, 0xA0000000, 0xF0000000)
        ]
        records = [record.to_dict() for record in mutation_pass.get_records()]
        expect(mutation_pass.get_support().supports("ELF", "arm"))
        expect(result["functions_virtualized"] == 1 and len(records) == 1, result)
        expect(records[0]["metadata"]["candidate_proof"] == "complete_single_block_mov_r0_imm8_bx_lr", records[0])
        expect(before == after, "ELF ARM32/A32 virtualization changed caller-visible state")
        expect(original != mutated)
        binary.save()
    updated_file = target.read_bytes()
    changed = {index for index, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new}
    expect(len(updated_file) == len(original_file), "ELF layout size changed")
    expect(changed and changed <= set(range(int(text["paddr"]), int(text["paddr"]) + text_size)))


@pytest.mark.integration
def test_elf_arm32_a32_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_arm32_a32")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation_pass = CodeVirtualizationPass({"probability": 0.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.run(binary)
        expect(result["functions_virtualized"] == 0, result)
        expect(mutation_pass.get_records() == [])
        binary.save()
    expect(target.read_bytes() == original, "zero-probability ELF ARM32/A32 virtualization changed the image")


@pytest.mark.integration
def test_elf_arm32_a32_partial_entry_write_restores_entry_and_vm_cave(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_arm32_a32")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        entry_address = int(
            next(function for function in binary.get_functions() if function.get("name") == "sym.vm_target")["addr"]
        )
        write_bytes = binary.write_bytes
        failed = False

        def partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal failed
            previous = binary.read_bytes(address, len(data))
            if address == entry_address and data != previous:
                failed = True
                expect(write_bytes(address, data[:2]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_write)
        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.run(binary)
        binary.save()
    expect(failed and result["functions_virtualized"] == 0, result)
    expect(target.read_bytes() == original, "failed ELF ARM32/A32 installation left bytes modified")


@pytest.mark.integration
@pytest.mark.parametrize(
    "unsafe_kind", ("relocatable", "dynamic_segment", "unwind_segment", "relocation", "text_alias")
)
def test_elf_arm32_a32_rejects_unsafe_images_without_writes(unsafe_kind: str, tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_arm32_a32")
    image = bytearray(target.read_bytes())
    if unsafe_kind == "relocatable":
        struct.pack_into("<H", image, 16, 1)
    elif unsafe_kind in {"dynamic_segment", "unwind_segment", "text_alias"}:
        program_offset = struct.unpack_from("<I", image, 28)[0]
        entry_size, count = struct.unpack_from("<HH", image, 42)
        headers = [program_offset + index * entry_size for index in range(count)]
        if unsafe_kind == "text_alias":
            header = next(item for item in headers if struct.unpack_from("<I", image, item)[0] == 1)
            struct.pack_into("<II", image, header + 4, 0x1000, 0x10000)
        else:
            stack = next(item for item in headers if struct.unpack_from("<I", image, item)[0] == _PT_GNU_STACK)
            struct.pack_into("<I", image, stack, 2 if unsafe_kind == "dynamic_segment" else _PT_ARM_EXIDX)
    else:
        section_offset = struct.unpack_from("<I", image, 32)[0]
        entry_size, count, string_index = struct.unpack_from("<HHH", image, 46)
        string_header = section_offset + string_index * entry_size
        names_offset, names_size = struct.unpack_from("<II", image, string_header + 16)
        names = image[names_offset : names_offset + names_size]
        section = next(
            section_offset + index * entry_size
            for index in range(1, count)
            if names[struct.unpack_from("<I", image, section_offset + index * entry_size)[0] :].startswith(
                b".comment\0"
            )
        )
        struct.pack_into("<I", image, section + 4, 9)  # SHT_REL
    target.write_bytes(image)
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = CodeVirtualizationPass({"probability": 1.0, "seed": 31}).run(binary)
        binary.save()
    expect(result["functions_virtualized"] == 0, result)
    expect(target.read_bytes() == image, f"unsafe ELF ARM32/A32 {unsafe_kind} image was modified")
