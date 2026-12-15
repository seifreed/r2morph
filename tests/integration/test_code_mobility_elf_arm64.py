"""Bounded Unicorn evidence for CodeMobility on static ELF64 AArch64."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_elf_arm64.s"
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_FUNCTION_SIZE = 12


def _build_elf_arm64(tmp_path: Path) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF AArch64 CodeMobility evidence requires clang, ld.lld, and radare2")
    object_file = tmp_path / "code_mobility_elf_arm64.o"
    binary = tmp_path / "code_mobility_elf_arm64"
    linker_script = tmp_path / "code_mobility_elf_arm64.ld"
    linker_script.write_text(
        "ENTRY(target)\n"
        "PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); }\n"
        "SECTIONS { . = SIZEOF_HEADERS; .text : { *(.text) } :text }\n",
        encoding="ascii",
    )
    run_command([clang, "--target=aarch64-linux-gnu", "-c", _SOURCE, "-o", object_file], check=True, text=True)
    run_command(
        [
            linker,
            "-m",
            "aarch64elf",
            "--no-eh-frame-hdr",
            "-T",
            linker_script,
            object_file,
            "-o",
            binary,
        ],
        check=True,
        text=True,
    )
    return binary


def _emulate(text: bytes, entry_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    code_map_size = ((len(text) + 0xFFF) // 0x1000 + 1) * 0x1000
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, text)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    stop = _CODE_BASE + code_map_size - 4
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x101 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_CODE_BASE + entry_offset, stop, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _analyze(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    functions = binary.get_functions()
    function = next(function for function in functions if function.get("addr") == text["vaddr"])
    return text, function


@pytest.mark.integration
def test_elf_arm64_code_mobility_preserves_full_emulated_state(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "movable.elf"
    shutil.copyfile(source, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text, function = _analyze(binary)
        text_start = int(text["vaddr"])
        text_size = int(text["size"])
        text_before = binary.read_bytes(text_start, text_size)
        before = [
            _emulate(text_before, 0, value, nzcv)
            for value in (0, 1, 0x12345678, 0xFFFFFFFFFFFFFFF8)
            for nzcv in range(16)
        ]
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        text_after = binary.read_bytes(text_start, text_size)
        binary.save()

    updated_file = target.read_bytes()
    after = [
        _emulate(text_after, 0, value, nzcv) for value in (0, 1, 0x12345678, 0xFFFFFFFFFFFFFFF8) for nzcv in range(16)
    ]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new}
    file_text_start = int(text["paddr"])
    expect(result["blocks_moved"] == 1 and len(records) == 1, result)
    cave_address = int(records[0]["metadata"]["cave_address"])
    cave_offset = cave_address - text_start
    expect(_FUNCTION_SIZE <= cave_offset <= text_size - _FUNCTION_SIZE, f"cave offset={cave_offset}")
    expect(text_before[cave_offset : cave_offset + _FUNCTION_SIZE] == b"\x00" * _FUNCTION_SIZE)
    allowed = set(range(file_text_start, file_text_start + _FUNCTION_SIZE)) | set(
        range(file_text_start + cave_offset, file_text_start + cave_offset + _FUNCTION_SIZE)
    )
    expect(records[0]["metadata"]["architecture_mode"] == "AArch64")
    expect(before == after, "ELF AArch64 code mobility changed architectural state")
    expect(
        [state[0][0] for state in after[::16]]
        == [(value + 7) & 0xFFFFFFFFFFFFFFFF for value in (0, 1, 0x12345678, 0xFFFFFFFFFFFFFFF8)]
    )
    expect(bool(changed) and changed <= allowed, changed)
    expect(len(original_file) == len(updated_file), "ELF layout changed")
    expect(int(function["size"]) == _FUNCTION_SIZE)


@pytest.mark.integration
def test_elf_arm64_code_mobility_rejects_non_executable_elf_without_writes(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "unsupported.elf"
    original = bytearray(source.read_bytes())
    original[16:18] = (3).to_bytes(2, "little")  # ET_DYN is outside the static ET_EXEC cell.
    target.write_bytes(original)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0, result)
    expect(target.read_bytes() == before, "unsupported ELF AArch64 input was modified")


@pytest.mark.integration
def test_elf_arm64_code_mobility_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "probability-zero.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation_pass = CodeMobilityPass({"probability": 0.0, "max_blocks": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero ELF AArch64 code mobility changed the full image")


@pytest.mark.integration
def test_elf_arm64_code_mobility_rolls_back_partial_trampoline_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "rollback.elf"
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
    expect(target.read_bytes() == original, "partial ELF AArch64 trampoline write was not rolled back")


@pytest.mark.integration
def test_elf_arm64_code_mobility_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "validation-rejection.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "ELF AArch64 code mobility bypassed its configured validator")
    expect(result["blocks_moved"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_code_mobility_validator_exception_restores_full_image(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "validator-exception.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()
    mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})

    def fail_validation(_binary: Binary, _record: dict[str, Any]) -> Any:
        raise ValueError("injected ELF AArch64 code-mobility validator failure")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        with pytest.raises(ValueError, match="injected ELF AArch64 code-mobility validator failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained ELF AArch64 code-mobility records")
    expect(target.read_bytes() == original, "validator exception changed the full ELF AArch64 image")
