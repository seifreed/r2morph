"""Bounded Unicorn evidence for CodeMobility on static ELF32 ARM A32."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, Uc, arm_const

from r2morph.core.binary import Binary
from r2morph.core.engine import MorphEngine
from r2morph.core.engine_run import EngineRunOptions
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_elf_arm32_a32.s"
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_FUNCTION_SIZE = 12
_CAVE_OFFSET = _FUNCTION_SIZE + 4  # reserve the ELF $d mapping word at the zero-run boundary
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF32_SECTION_HEADER_SIZE = 40
_ELF32_PT_LOAD = 1
_ELF32_SHT_REL = 9


def _build_elf_arm32(tmp_path: Path, source_path: Path = _SOURCE) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF32 ARM A32 CodeMobility evidence requires clang, ld.lld, and radare2")
    obj, binary, script = (
        tmp_path / name for name in ("code_mobility_arm32.o", "code_mobility_arm32", "code_mobility_arm32.ld")
    )
    script.write_text(
        "ENTRY(target)\nPHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); }\n"
        "SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } :text }\n",
        encoding="ascii",
    )
    run_command([clang, "--target=arm-linux-gnueabi", "-c", source_path, "-o", obj], check=True, text=True)
    run_command([linker, "-m", "armelf", "--no-eh-frame-hdr", "-T", script, obj, "-o", binary], check=True, text=True)
    return binary


def _append_program_headers(image: bytes, headers: tuple[tuple[int, ...], ...]) -> bytes:
    phoff = struct.unpack_from("<I", image, 28)[0]
    entry_size, count = struct.unpack_from("<HH", image, 42)
    expect(entry_size == _ELF32_PROGRAM_HEADER_SIZE and count > 0)
    existing = [image[phoff + index * entry_size : phoff + (index + 1) * entry_size] for index in range(count)]
    expect(all(len(header) == entry_size for header in existing))
    table_offset = len(image)
    appended = b"".join(existing) + b"".join(struct.pack("<IIIIIIII", *header) for header in headers)
    modified = bytearray(image + appended)
    struct.pack_into("<I", modified, 28, table_offset)
    struct.pack_into("<H", modified, 44, count + len(headers))
    return bytes(modified)


def _set_section_type(image: bytes, section_name: bytes, section_type: int) -> bytes:
    modified = bytearray(image)
    section_offset = struct.unpack_from("<I", modified, 32)[0]
    entry_size, count, string_index = struct.unpack_from("<HHH", modified, 46)
    expect(entry_size == _ELF32_SECTION_HEADER_SIZE and string_index < count)
    string_header = section_offset + string_index * entry_size
    string_offset, string_size = struct.unpack_from("<II", modified, string_header + 16)
    names = modified[string_offset : string_offset + string_size]
    for index in range(count):
        header = section_offset + index * entry_size
        name_offset = struct.unpack_from("<I", modified, header)[0]
        if names[name_offset:].split(b"\0", 1)[0] == section_name:
            struct.pack_into("<I", modified, header + 4, section_type)
            return bytes(modified)
    raise AssertionError(f"missing ELF section {section_name!r}")


def _section_header_offset(image: bytes, section_name: bytes) -> int:
    section_offset = struct.unpack_from("<I", image, 32)[0]
    entry_size, count, string_index = struct.unpack_from("<HHH", image, 46)
    string_header = section_offset + string_index * entry_size
    string_offset, string_size = struct.unpack_from("<II", image, string_header + 16)
    names = image[string_offset : string_offset + string_size]
    for index in range(count):
        header = section_offset + index * entry_size
        name_offset = struct.unpack_from("<I", image, header)[0]
        if names[name_offset:].split(b"\0", 1)[0] == section_name:
            return header
    raise AssertionError(f"missing ELF section {section_name!r}")


def _assert_unsupported_image_is_unchanged(tmp_path: Path, image: bytes) -> None:
    target = tmp_path / "unsupported.elf"
    target.write_bytes(image)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        expect(result["blocks_moved"] == 0, result)
        binary.save()
    expect(target.read_bytes() == image, "unsupported ELF ARM input was modified")


def _emulate(text: bytes, entry_offset: int, value: int, cpsr: int) -> tuple[Any, ...]:
    map_size = ((len(text) + 0xFFF) // 0x1000 + 1) * 0x1000
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, text)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    stop = _CODE_BASE + map_size - 4
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, cpsr)
    for index in range(13):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), 0x101 + index * 0x101)
    emulator.reg_write(arm_const.UC_ARM_REG_R0, value)
    emulator.reg_write(arm_const.UC_ARM_REG_R1, 0x13579BDF)
    emulator.reg_write(arm_const.UC_ARM_REG_R2, 0x2468ACE0)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, stop)
    for index in range(32):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_D{index}"), 0x0102030405060708 + index)
    emulator.emu_start(_CODE_BASE + entry_offset, stop, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_D{index}")) for index in range(32)),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _analyze(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    function = next(function for function in binary.get_functions() if function.get("addr") == text["vaddr"])
    return text, function


@pytest.mark.integration
def test_elf_arm32_a32_code_mobility_preserves_machine_state(tmp_path: Path) -> None:
    source = _build_elf_arm32(tmp_path)
    target = tmp_path / "movable.elf"
    shutil.copyfile(source, target)
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        text, function = _analyze(binary)
        start, size = int(text["vaddr"]), int(text["size"])
        before_text = binary.read_bytes(start, size)
        before = [
            _emulate(before_text, 0, value, cpsr)
            for value in (0, 1, 0x12345678, 0xFFFFFFF8)
            for cpsr in (0x10, 0x20000010, 0x40000010, 0x80000010)
        ]
        mutation = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        after_text = binary.read_bytes(start, size)
        binary.save()
    updated = target.read_bytes()
    after = [
        _emulate(after_text, 0, value, cpsr)
        for value in (0, 1, 0x12345678, 0xFFFFFFF8)
        for cpsr in (0x10, 0x20000010, 0x40000010, 0x80000010)
    ]
    changed = {i for i, (old, new) in enumerate(zip(original_file, updated, strict=True)) if old != new}
    file_text_start = int(text["paddr"])
    allowed = set(range(file_text_start, file_text_start + _FUNCTION_SIZE)) | set(
        range(file_text_start + _CAVE_OFFSET, file_text_start + _CAVE_OFFSET + _FUNCTION_SIZE)
    )
    expect(result["blocks_moved"] == 1 and len(records) == 1, result)
    expect(records[0]["metadata"]["cave_address"] == start + _CAVE_OFFSET)
    expect(records[0]["metadata"]["architecture_mode"] == "A32")
    expect(before == after, "ELF ARM A32 code mobility changed observable machine state")
    expect(
        [state[0][0] for state in after[::4]] == [(value + 7) & 0xFFFFFFFF for value in (0, 1, 0x12345678, 0xFFFFFFF8)]
    )
    expect(bool(changed) and changed <= allowed, changed)
    expect(len(original_file) == len(updated), "ELF layout changed")
    expect(int(function["size"]) == _FUNCTION_SIZE)


@pytest.mark.integration
def test_elf_arm32_a32_does_not_use_symbol_owned_zero_cave_without_xrefs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_path = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_elf_arm32_symbol_cave.s"
    target = tmp_path / "symbol_owned_cave.elf"
    target.write_bytes(_build_elf_arm32(tmp_path, source_path).read_bytes())
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        text, function = _analyze(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        cave_address = int(text["vaddr"]) + _FUNCTION_SIZE
        expect(
            CodeMobilityPass._arm32_has_incoming_xrefs(binary, cave_address, _FUNCTION_SIZE, include_entry=True)
            is False
        )
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0, result)
    expect(target.read_bytes() == original, "CodeMobility overwrote a symbol-owned zero cave without xrefs")


@pytest.mark.integration
def test_elf_arm32_a32_rejects_et_dyn_without_writes(tmp_path: Path) -> None:
    target = tmp_path / "unsupported.elf"
    original = bytearray(_build_elf_arm32(tmp_path).read_bytes())
    original[16:18] = (3).to_bytes(2, "little")
    target.write_bytes(original)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0, result)
    expect(target.read_bytes() == bytes(original), "unsupported ELF ARM input was modified")


@pytest.mark.integration
def test_elf_arm32_a32_rolls_back_partial_trampoline_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "rollback.elf"
    source = _build_elf_arm32(tmp_path)
    shutil.copyfile(source, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        text, _function = _analyze(binary)
        source_address = int(text["vaddr"])
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_source_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if address == source_address and not failed_once:
                failed_once = True
                expect(write_bytes(address, data[:4]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_source_write)
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(failed_once and result["blocks_moved"] == 0, result)
    expect(target.read_bytes() == original, "partial ELF ARM trampoline write was not rolled back")


@pytest.mark.integration
def test_elf_arm32_a32_unrecoverable_cave_rollback_aborts_pipeline_without_saving(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "rollback_failure.elf"
    source = _build_elf_arm32(tmp_path)
    shutil.copyfile(source, target)
    original = target.read_bytes()
    output = tmp_path / "must_not_be_saved.elf"
    with MorphEngine() as engine:
        engine.load_binary(target).analyze()
        binary = engine.binary
        if binary is None:
            raise RuntimeError("engine failed to open the ELF fixture")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        cave_address = int(text["vaddr"]) + _CAVE_OFFSET
        write_bytes = binary.write_bytes
        cave_write_attempted = False
        rollback_attempted = False

        def partial_cave_then_fail_restore(address: int, data: bytes) -> bool:
            nonlocal cave_write_attempted, rollback_attempted
            if address == cave_address and data == bytes(len(data)):
                rollback_attempted = True
                return False
            if address == cave_address and not cave_write_attempted:
                cave_write_attempted = True
                expect(write_bytes(address, data[:4]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_cave_then_fail_restore)
        engine.add_mutation(CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}))
        save_calls: list[Path] = []
        monkeypatch.setattr(engine, "save", lambda path: save_calls.append(Path(path)))
        with pytest.raises(MutationRollbackError, match="Code mobility rollback could not verify"):
            engine.run(EngineRunOptions(rollback_policy="skip-invalid-pass"))
            engine.save(output)

    expect(cave_write_attempted and rollback_attempted, "rollback failure path was not exercised")
    expect(not save_calls and not output.exists(), "engine saved output after an unrecoverable mutation rollback")
    expect(target.read_bytes() == original, "failed mutation modified the original input")


@pytest.mark.integration
def test_elf_arm32_a32_probability_zero_is_byte_identical(tmp_path: Path) -> None:
    target = tmp_path / "probability_zero.elf"
    shutil.copyfile(_build_elf_arm32(tmp_path), target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation = CodeMobilityPass({"probability": 0.0, "max_blocks": 1, "seed": 0})
        result = mutation.apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0 and mutation.get_records() == [], result)
    expect(target.read_bytes() == original, "probability-zero ELF ARM CodeMobility changed the image")


@pytest.mark.integration
@pytest.mark.parametrize(
    "program_type",
    (
        pytest.param(2, id="pt_dynamic"),
        pytest.param(3, id="pt_interp"),
        pytest.param(0x6474E550, id="pt_gnu_eh_frame"),
        pytest.param(0x70000001, id="pt_arm_exidx"),
    ),
)
def test_elf_arm32_a32_rejects_unsupported_program_headers_without_writes(program_type: int, tmp_path: Path) -> None:
    source = _build_elf_arm32(tmp_path)
    original = _append_program_headers(source.read_bytes(), ((program_type, 0, 0, 0, 0, 0, 0, 1),))
    _assert_unsupported_image_is_unchanged(tmp_path, original)


@pytest.mark.integration
def test_elf_arm32_a32_rejects_relocation_section_without_writes(tmp_path: Path) -> None:
    image = _set_section_type(_build_elf_arm32(tmp_path).read_bytes(), b".comment", _ELF32_SHT_REL)
    _assert_unsupported_image_is_unchanged(tmp_path, image)


@pytest.mark.integration
@pytest.mark.parametrize(
    "alignment_case",
    (pytest.param("non_power_of_two", id="non_power_of_two"), pytest.param("incongruent", id="incongruent")),
)
def test_elf_arm32_a32_rejects_malformed_load_alignment_without_writes(alignment_case: str, tmp_path: Path) -> None:
    image = bytearray(_build_elf_arm32(tmp_path).read_bytes())
    phoff = struct.unpack_from("<I", image, 28)[0]
    entry_size = struct.unpack_from("<H", image, 42)[0]
    load_header = next(
        phoff + index * entry_size
        for index in range(struct.unpack_from("<H", image, 44)[0])
        if struct.unpack_from("<I", image, phoff + index * entry_size)[0] == _ELF32_PT_LOAD
    )
    if alignment_case == "non_power_of_two":
        struct.pack_into("<I", image, load_header + 28, 3)
    else:
        struct.pack_into("<I", image, load_header + 28, 0x1000)
        struct.pack_into("<I", image, load_header + 8, 1)
    _assert_unsupported_image_is_unchanged(tmp_path, bytes(image))


@pytest.mark.integration
def test_elf_arm32_a32_rejects_page_aliased_load_without_writes(tmp_path: Path) -> None:
    image = _build_elf_arm32(tmp_path).read_bytes()
    text_offset = struct.unpack_from("<I", image, _section_header_offset(image, b".text") + 16)[0]
    alias = (_ELF32_PT_LOAD, text_offset, 0x1000, 0x1000, 4, 4, 4, 1)
    aliased_image = _append_program_headers(image, (alias,))
    _assert_unsupported_image_is_unchanged(tmp_path, aliased_image)
