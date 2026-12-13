"""Bounded Unicorn evidence for static ELF32 ARM/A32 function outlining."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.platform.elf_handler import ELFHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_elf_arm32.s"
_CAVE_SYMBOL_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_elf_arm32_cave_symbol.s"
_STACK_BASE = 0x300000
_RETURN_ADDRESS = 0x700000


def _build_fixture(output: Path, source: Path = _SOURCE) -> Path:
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("clang is required to build the ELF ARM32 fixture")
    result = run_command(
        [
            compiler,
            "-target",
            "armv7-linux-gnueabi",
            "-marm",
            "-nostdlib",
            "-static",
            "-fuse-ld=lld",
            "-Wl,-e,_start",
            "-Wl,--image-base=0",
            "-Wl,-Ttext=0x1000",
            "-Wl,-z,max-page-size=4096",
            "-Wl,--build-id=none",
            "-o",
            output,
            source,
        ],
        timeout=30,
        capture_output=True,
        text=True,
    )
    expect(result.returncode == 0, {"stdout": result.stdout, "stderr": result.stderr})
    return output


def _run_function(
    text: bytes, text_address: int, function_address: int, values: tuple[int, ...], cpsr: int
) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    page_start = text_address & ~0xFFF
    page_end = (text_address + len(text) + 0xFFF) & ~0xFFF
    emulator.mem_map(page_start, page_end - page_start, UC_PROT_ALL)
    emulator.mem_write(text_address, text)
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    emulator.mem_map(_RETURN_ADDRESS & ~0xFFF, 0x1000, UC_PROT_ALL)
    stack_pointer = _STACK_BASE + 0x800
    stack_before = bytes(range(128))
    emulator.mem_write(stack_pointer - len(stack_before), stack_before)
    for index, value in enumerate(values):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), value)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _RETURN_ADDRESS)
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, cpsr)

    def stop_at_return(uc: Any, address: int, _size: int, _user_data: Any) -> None:
        if address == _RETURN_ADDRESS:
            uc.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, stop_at_return)
    emulator.emu_start(function_address, 0, count=32)
    return (
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
        bytes(emulator.mem_read(stack_pointer - len(stack_before), len(stack_before))),
    )


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    for function in binary.get_functions():
        binary.r2.cmd(f"af @ 0x{int(function['addr']):x}")
    binary._functions_cache = None


@pytest.mark.integration
def test_elf_arm32_function_outlining_preserves_full_modeled_state(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_address = int(text["vaddr"])
        text_size = int(text["size"])
        original_text = binary.read_bytes(text_address, text_size)
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        function_address = int(function["addr"])
        caves = FunctionOutliningPass._elf_arm32_caves(binary, (text_address, text_size))
        expect(bool(caves), "the fixture has no all-zero text cave")
        cave = caves[0]
        # R2 versions differ on whether `af @ <zero padding>` emits an auto
        # function. Inject the equivalent aflj record so this test always
        # exercises the product's unowned all-zero auto-function filter.
        functions = [
            item
            for item in binary.get_functions()
            if not (item.get("name", "").startswith("fcn.") and item.get("addr") == cave.address)
        ]
        auto_function = {"name": f"fcn.{cave.address:08x}", "addr": cave.address, "size": cave.size}
        expect(binary.read_bytes(cave.address, cave.size) == bytes(cave.size))
        functions.append(auto_function)
        binary._functions_cache = functions
        reserved_ranges = FunctionOutliningPass._elf_arm32_reserved_ranges(binary, functions)
        expect(
            reserved_ranges is not None
            and not any(start < cave.address + cave.size and cave.address < end for start, end in reserved_ranges),
            "an unowned all-zero auto-function reserved the code cave",
        )
        cases = [
            (tuple((0x1020304 * (index + 1) + value) & 0xFFFFFFFF for index in range(13)), 0x10 | flags)
            for value in (0, 1, 9, 0x12345678, 0xFFFFFFFF)
            for flags in range(16)
        ]
        before = [_run_function(original_text, text_address, function_address, regs, flags) for regs, flags in cases]
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_address, text_size)
        support = mutation_pass.get_support()
        binary.save()

    updated_file = target.read_bytes()
    after = [_run_function(mutated_text, text_address, function_address, regs, flags) for regs, flags in cases]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new}
    expect(support.supports("ELF", "arm"), support)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(before == after, "ELF ARM32 outlining changed modeled registers, CPSR, PC, or stack memory")
    expect(bool(changed) and changed <= set(range(int(text["paddr"]), int(text["paddr"]) + text_size)))
    expect(len(original_file) == len(updated_file), "function outlining changed ELF layout")


@pytest.mark.integration
def test_elf_arm32_function_outlining_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    original_file = target.read_bytes()
    monkeypatch.setattr("r2morph.mutations.function_outlining.random.random", lambda: 0.0)
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["functions_outlined"] == 0 and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "zero probability emitted a function-outlining record")
    expect(target.read_bytes() == original_file, "zero probability changed the complete ELF ARM32 image")


@pytest.mark.integration
def test_elf_arm32_function_outlining_rejects_non_et_exec_without_writes(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    data = bytearray(target.read_bytes())
    data[16:18] = b"\x03\x00"
    target.write_bytes(data)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == original, "non-ET_EXEC ELF ARM32 input was modified")


@pytest.mark.integration
@pytest.mark.parametrize("unsupported_layout", ["dynamic-loader", "relocation", "unwind", "page-alias"])
def test_elf_arm32_function_outlining_rejects_unsupported_layout_without_writes(
    tmp_path: Path, unsupported_layout: str
) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    handler = ELFHandler(target)
    header = handler._parse_elf_header()
    if header is None:
        pytest.fail("generated ARM32 fixture has no ELF header")
    segments = handler.get_segments()
    sections = handler.get_sections()
    data = bytearray(target.read_bytes())
    if unsupported_layout == "dynamic-loader":
        stack = next(segment for segment in segments if segment["type_name"] == "GNU_STACK")
        struct.pack_into("<I", data, header["e_phoff"] + stack["index"] * header["e_phentsize"], 2)
    elif unsupported_layout == "relocation":
        comment = next(section for section in sections if section["name"] == ".comment")
        offset = header["e_shoff"] + comment["index"] * header["e_shentsize"] + 4
        struct.pack_into("<I", data, offset, 9)  # SHT_REL
    elif unsupported_layout == "unwind":
        attributes = next(section for section in sections if section["name"] == ".ARM.attributes")
        string_table = sections[header["e_shstrndx"]]
        names = bytes(data[string_table["offset"] : string_table["offset"] + string_table["size"]])
        name_offset = names.index(b".ARM.attributes\0")
        data[string_table["offset"] + name_offset : string_table["offset"] + name_offset + 10] = b".eh_frame\0"
        expect(attributes["size"] > 0, "generated ARM32 fixture has an empty attribute section")
    else:
        text = next(section for section in sections if section["name"] == ".text")
        read_only_load = next(segment for segment in segments if segment["type"] == 1 and not segment["flags"] & 1)
        offset = header["e_phoff"] + read_only_load["index"] * header["e_phentsize"]
        alias_address = int(text["vaddr"]) + 0xF00
        struct.pack_into("<II", data, offset + 8, alias_address, alias_address)
        struct.pack_into("<I", data, offset + 28, 1)
    target.write_bytes(data)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0, {"layout": unsupported_layout, "result": result})
    expect(target.read_bytes() == original, f"unsupported ELF ARM32 {unsupported_layout} image was modified")


@pytest.mark.integration
@pytest.mark.parametrize("xref_target", ["function-interior", "code-cave"])
def test_elf_arm32_function_outlining_rejects_incoming_xrefs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, xref_target: str
) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        address = int(function["addr"])
        if xref_target == "function-interior":
            referenced_address = address + 4
        else:
            caves = FunctionOutliningPass._elf_arm32_caves(binary, (int(text["vaddr"]), int(text["size"])))
            referenced_address = caves[0].address
        cmdj = binary.r2.cmdj

        def cmdj_with_reference(command: str) -> Any:
            if command == f"axtj @ 0x{referenced_address:x}":
                return [{"from": address, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_reference)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_file, f"ELF ARM32 outlining ignored an incoming xref to {xref_target}")


@pytest.mark.integration
def test_elf_arm32_function_outlining_rejects_unreferenced_declared_symbol_at_cave(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32", _CAVE_SYMBOL_SOURCE)
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        cave = FunctionOutliningPass._elf_arm32_caves(binary, (int(text["vaddr"]), int(text["size"])))[0]
        expect(binary.r2.cmdj(f"axtj @ 0x{cave.address:x}") == [], "negative case unexpectedly has a cave xref")
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0, result)
    expect(target.read_bytes() == original_file, "outlining overwrote an unreferenced but claimed code cave")


@pytest.mark.integration
def test_elf_arm32_function_outlining_restores_partial_entry_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        function_start = int(function["addr"])
        function_end = function_start + int(function["size"])
        write_bytes = binary.write_bytes
        failed = False

        def partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal failed
            original = binary.read_bytes(address, len(data))
            if function_start <= address < function_end and data != original:
                failed = True
                expect(write_bytes(address, data[:4]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_write)
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(failed and result["chunks_relocated"] == 0, result)
    expect(target.read_bytes() == original_file, "partial entry write left ELF ARM32 code or cave modified")


@pytest.mark.integration
def test_elf_arm32_function_outlining_aborts_if_rollback_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_arm32")
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        function_start = int(function["addr"])
        function_end = function_start + int(function["size"])
        original_function = binary.read_bytes(function_start, function_end - function_start)
        write_bytes = binary.write_bytes
        failed = False

        def partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal failed
            original = binary.read_bytes(address, len(data))
            if function_start <= address < function_end and data != original and not failed:
                failed = True
                expect(write_bytes(address, data[:4]))
                return False
            if failed and address == function_start and data == original_function:
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_write)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        with pytest.raises(MutationRollbackError, match="rollback failed"):
            mutation_pass.apply(binary)

    expect(failed, "the failure injector did not create a partial write")
    expect(not mutation_pass.get_records(), "an unrolled-back write was recorded as a successful mutation")
