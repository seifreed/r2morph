"""Bounded Unicorn evidence for static ELF AArch64 function outlining."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_elf_aarch64.s"
_STACK_BASE = 0x300000
_RETURN_ADDRESS = 0x700000


def _build_fixture(output: Path) -> Path:
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("clang is required to build the ELF AArch64 fixture")
    result = run_command(
        [
            compiler,
            "-target",
            "aarch64-linux-gnu",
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
            _SOURCE,
        ],
        timeout=30,
        capture_output=True,
        text=True,
    )
    expect(result.returncode == 0, {"stdout": result.stdout, "stderr": result.stderr})
    return output


def _run_function(text: bytes, text_address: int, function_address: int, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    page_start = text_address & ~0xFFF
    page_end = (text_address + len(text) + 0xFFF) & ~0xFFF
    emulator.mem_map(page_start, page_end - page_start, UC_PROT_ALL)
    emulator.mem_write(text_address, text)
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(function_address, _RETURN_ADDRESS, count=64)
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


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    for function in binary.get_functions():
        binary.r2.cmd(f"af @ 0x{int(function['addr']):x}")
    binary._functions_cache = None


@pytest.mark.integration
def test_elf_aarch64_function_outlining_preserves_full_emulated_state(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_address = int(text["vaddr"])
        text_size = int(text["size"])
        original_text = binary.read_bytes(text_address, text_size)
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        function_address = int(function["addr"])
        before = [
            _run_function(original_text, text_address, function_address, value, flags)
            for value in (0, 9, 10, 11, 0x12345678, 0xFFFFFFFF)
            for flags in range(16)
        ]
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_address, text_size)
        support = mutation_pass.get_support()
        binary.save()

    updated_file = target.read_bytes()
    after = [
        _run_function(mutated_text, text_address, function_address, value, flags)
        for value in (0, 9, 10, 11, 0x12345678, 0xFFFFFFFF)
        for flags in range(16)
    ]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new}
    expect(support.supports("ELF", "arm64"), support)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(before == after, "ELF AArch64 outlined code changed full architectural state")
    expect(bool(changed) and changed <= set(range(int(text["paddr"]), int(text["paddr"]) + text_size)))
    expect(len(original_file) == len(updated_file), "function outlining changed ELF layout")


@pytest.mark.integration
def test_elf_aarch64_function_outlining_rejects_non_et_exec_without_writes(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
    data = bytearray(target.read_bytes())
    data[16:18] = b"\x03\x00"
    target.write_bytes(data)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == original, "non-ET_EXEC ELF AArch64 input was modified")


@pytest.mark.integration
def test_elf_aarch64_function_outlining_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = FunctionOutliningPass({"probability": 0.0, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, result)
    expect(target.read_bytes() == original, "probability-zero ELF AArch64 outlining changed the image")


@pytest.mark.integration
def test_elf_aarch64_function_outlining_restores_partial_entry_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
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
    expect(target.read_bytes() == original_file, "a partial entry write left ELF code or a cave modified")


@pytest.mark.integration
def test_elf_aarch64_function_outlining_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
    original = target.read_bytes()
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda _binary, _address: {},
        validate_mutation=reject_validation,
    )
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the ELF AArch64 outlining record")
    expect(result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained outlining records")
    expect(target.read_bytes() == original, "validator rejection did not restore the full image")


@pytest.mark.integration
def test_elf_aarch64_function_outlining_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "function_outlining_elf_aarch64")
    original = target.read_bytes()
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise OSError("injected validation failure")

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda _binary, _address: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained outlining records")
    expect(target.read_bytes() == original, "validator exception did not restore the full image")
