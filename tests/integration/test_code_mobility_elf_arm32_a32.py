"""Bounded Unicorn evidence for CodeMobility on static ELF32 ARM A32."""

from __future__ import annotations

import shutil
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
