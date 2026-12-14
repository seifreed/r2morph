"""Bounded emulated FunctionOutlining evidence for Mach-O AArch64."""

from __future__ import annotations

import hashlib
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

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_macho_arm64.o"
_FIXTURE_SHA256 = "797a3de55162975eb00aee8b6a06fc369d929246609c121ef5853ccb60a4d0c1"
_TEXT_ADDRESS = 0
_FUNCTION_ADDRESS = 0
_OUTLINED_ADDRESS = 4
_OUTLINED_SIZE = 4
_CAVE_ADDRESS = 0x20
_CODE_BASE = 0x100000
_RETURN_ADDRESS = 0x1FFC
_STACK_ADDRESS = 0x3000


def _emulate(text: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_CODE_BASE, 0x1000, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, text)
    emulator.mem_map(_STACK_ADDRESS, 0x1000, UC_PROT_ALL)
    stack_start = _STACK_ADDRESS + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _CODE_BASE + _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_ADDRESS + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_CODE_BASE + _FUNCTION_ADDRESS, _CODE_BASE + _RETURN_ADDRESS, count=64)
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


def _prepare(binary: Binary) -> None:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section.get("name", "").endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None


@pytest.mark.integration
def test_macho_arm64_function_outlining_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        text = next(section for section in binary.get_sections() if section.get("name", "").endswith("__text"))
        original_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        cases = [(value, flags) for value in (0, 1, 9, 10, 11, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        before = [_emulate(original_text, value, flags) for value, flags in cases]

        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value, flags in cases]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    outlined_offset = int(text["paddr"]) + _OUTLINED_ADDRESS
    cave_offset = int(text["paddr"]) + _CAVE_ADDRESS
    expect(support.supports("Mach-O", "arm64"), support)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == _OUTLINED_ADDRESS)
    expect(records[0]["size"] == _OUTLINED_SIZE)
    expect(before == after, "outlined Mach-O AArch64 chunk changed architectural state")
    expect([state[0][0] for state in after[::16]] == [2, 3, 11, 12, 13, 0x1234567A, 1])
    expect(
        bool(changed)
        and changed <= (set(range(outlined_offset, outlined_offset + 4)) | set(range(cave_offset, cave_offset + 8))),
        changed,
    )


@pytest.mark.integration
def test_macho_arm64_function_outlining_rejects_relocations_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    monkeypatch.setattr(FunctionOutliningPass, "_macho_arm64_has_no_relocations", staticmethod(lambda _binary: False))
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "relocated Mach-O AArch64 object was modified")


@pytest.mark.integration
def test_macho_arm64_function_outlining_rejects_unwind_sections_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        get_sections = binary.get_sections
        monkeypatch.setattr(
            binary,
            "get_sections",
            lambda: [*get_sections(), {"name": "__eh_frame", "size": 8, "vaddr": 0x200, "perm": "-r--"}],
        )
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "Mach-O AArch64 object with unwind metadata was modified")


@pytest.mark.integration
def test_macho_arm64_function_outlining_rejects_referenced_cave_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        cmdj = binary.r2.cmdj

        def cmdj_with_cave_xref(command: str) -> Any:
            if command == f"axtj @ 0x{_CAVE_ADDRESS:x}":
                return [{"from": 0x180, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_cave_xref)
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "referenced Mach-O AArch64 cave was modified")


@pytest.mark.integration
def test_macho_arm64_function_outlining_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O AArch64 outlining retained records")
    expect(target.read_bytes() == before, "probability-zero Mach-O AArch64 outlining changed the full image")


@pytest.mark.integration
def test_macho_arm64_function_outlining_restores_partial_entry_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare(binary)
        write_bytes = binary.write_bytes
        partial_write = False
        entry_preimages = {
            address: binary.read_bytes(address, _OUTLINED_SIZE)
            for address in (_OUTLINED_ADDRESS, _OUTLINED_ADDRESS + 8)
        }

        def partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal partial_write
            if address in entry_preimages and data != entry_preimages[address]:
                partial_write = True
                expect(write_bytes(address, data[:1]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_write)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained Mach-O AArch64 records")
    expect(target.read_bytes() == original_file, "partial entry write changed code or the complete cave image")


@pytest.mark.integration
def test_macho_arm64_function_outlining_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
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
        _prepare(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the Mach-O AArch64 outlining record")
    expect(result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O AArch64 outlining records")
    expect(target.read_bytes() == original, "validator rejection did not restore the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_function_outlining_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise OSError("injected validation failure")

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda _binary, _address: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        _prepare(binary)
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained Mach-O AArch64 outlining records")
    expect(target.read_bytes() == original, "validator exception did not restore the full Mach-O image")
