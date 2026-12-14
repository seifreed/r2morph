# ruff: noqa: S101
"""Bounded real-binary and Unicorn evidence for the Mach-O ARM32/A32 preview."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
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
from r2morph.mutations import code_virtualization_arm32_macho as a32_target
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_virtualization_macho_arm32_a32"
_FIXTURE_SOURCE = _FIXTURE.with_suffix(".s")
_TEXT_ADDRESS = 0x11D8
_ENTRY_FILE_OFFSET = 472
_CAVE_FILE_OFFSET = 480
_PAGE = 0x1000
_STACK = 0x400000
_STOP = 0x5000
_MOV_IMMEDIATE = 42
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


def _emulate(text: bytes, entry_offset: int, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(0x1000, 0x3000)
    emulator.mem_write(_TEXT_ADDRESS, text)
    emulator.mem_map(_STACK, _PAGE)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _STACK + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP)
    for register, value in zip(_OBSERVED[1:9], range(0x44444444, 0x4444444C), strict=True):
        emulator.reg_write(register, value)
    emulator.emu_start(_TEXT_ADDRESS + entry_offset, _STOP, count=128)
    return (
        *tuple(emulator.reg_read(register) for register in _OBSERVED),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000030,
    )


def _text_layout(path: Path) -> tuple[int, int, int, int]:
    data = path.read_bytes()
    count, command_bytes = struct.unpack_from("<II", data, 16)
    cursor = 28
    command_end = cursor + command_bytes
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, cursor)
        if command == 1:
            segment_name = data[cursor + 8 : cursor + 24].split(b"\0", 1)[0]
            section_count = struct.unpack_from("<I", data, cursor + 48)[0]
            if segment_name == b"__TEXT":
                for index in range(section_count):
                    section = cursor + 56 + index * 68
                    name = data[section : section + 16].split(b"\0", 1)[0]
                    if name == b"__text":
                        address, section_size, offset = struct.unpack_from("<III", data, section + 32)
                        return address, section_size, offset, struct.unpack_from("<I", data, cursor + 24)[0]
        cursor += size
    raise AssertionError(f"no __TEXT,__text section in {path} (commands end {command_end})")


def _open(path: Path) -> Binary:
    return Binary(path, writable=True)


@pytest.mark.integration
def test_public_preview_preserves_a32_leaf_semantics_under_unicorn(tmp_path: Path) -> None:
    assert _FIXTURE_SOURCE.is_file()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    target.chmod(0o755)
    address, _size, offset, _base = _text_layout(target)
    assert (address, offset) == (_TEXT_ADDRESS, _ENTRY_FILE_OFFSET)

    with _open(target) as binary:
        binary.analyze("aaa")
        image = a32_target.validate_target(binary)
        assert image is not None
        entry_address = image.text_address + (_ENTRY_FILE_OFFSET - image.text_offset)
        cave_address = image.text_address + (_CAVE_FILE_OFFSET - image.text_offset)
        candidate = a32_target.find_candidate(binary, entry_address)
        assert candidate is not None and candidate.immediate == _MOV_IMMEDIATE, (
            binary.get_arch_info(),
            binary.r2.cmdj(f"afij @ 0x{entry_address:x}"),
            binary.r2.cmdj(f"pdfj @ 0x{entry_address:x}"),
            a32_target._references(binary),
        )
        before_text = binary.read_bytes(image.text_address, image.text_size)
        before_states = [
            _emulate(before_text, candidate.entry - image.text_address, flags)
            for flags in (0x00000000, 0x50000000, 0xA0000000, 0xF0000000)
        ]

        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 1
        assert result["mutations_applied"] == 1
        assert result["mutations"][0]["metadata"]["architecture"] == "arm32_a32"
        after_text = binary.read_bytes(image.text_address, image.text_size)
        after_states = [
            _emulate(after_text, candidate.entry - image.text_address, flags)
            for flags in (0x00000000, 0x50000000, 0xA0000000, 0xF0000000)
        ]
        assert after_states == before_states
        assert (
            after_text[cave_address - image.text_address : cave_address - image.text_address + 40]
            != before_text[cave_address - image.text_address : cave_address - image.text_address + 40]
        )
        binary.save()
    assert target.stat().st_size == _FIXTURE.stat().st_size


@pytest.mark.integration
def test_public_preview_validator_rejection_restores_entry_and_cave(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "session")
    working_path = session.start(_FIXTURE)

    class RejectValidation:
        def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working_path, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=RejectValidation(),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 0
        assert result["mutations_applied"] == 0
        binary.save()
    assert working_path.read_bytes() == original


@pytest.mark.integration
def test_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    target.chmod(0o755)
    original = target.read_bytes()
    with _open(target) as binary:
        result = CodeVirtualizationPass(config={"probability": 0.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0
        assert result["mutations_applied"] == 0
        binary.save()
    assert target.read_bytes() == original


@pytest.mark.integration
def test_validator_exception_restores_entry_and_cave(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "session")
    working_path = session.start(_FIXTURE)

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> None:
        raise OSError("injected validation failure")

    with Binary(working_path, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=fail_validation),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.run(binary)
        binary.save()
    assert not mutation_pass.get_records()
    assert working_path.read_bytes() == original


@pytest.mark.integration
def test_install_write_failure_restores_entry_and_cave(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    target.chmod(0o755)
    original = target.read_bytes()
    with _open(target) as binary:
        binary.analyze("aaa")
        image = a32_target.validate_target(binary)
        assert image is not None
        entry_address = image.text_address + (_ENTRY_FILE_OFFSET - image.text_offset)
        candidate = a32_target.find_candidate(binary, entry_address)
        assert candidate is not None
        real_write = binary.write_bytes

        def fail_entry_install(address: int, patch: bytes) -> bool:
            if address == candidate.entry and patch != candidate.original[:4]:
                return False
            return real_write(address, patch)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_install)
        assert a32_target.install(binary, candidate) is None
        monkeypatch.setattr(binary, "write_bytes", real_write)
        binary.save()
    assert target.read_bytes() == original


@pytest.mark.integration
def test_partial_function_and_referenced_cave_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    partial = tmp_path / "partial"
    data = bytearray(_FIXTURE.read_bytes())
    struct.pack_into("<I", data, _ENTRY_FILE_OFFSET, 0xE3A0102A)  # mov r1, #42
    partial.write_bytes(data)
    with _open(partial) as binary:
        binary.analyze("aaa")
        image = a32_target.validate_target(binary)
        assert image is not None
        entry_address = image.text_address + (_ENTRY_FILE_OFFSET - image.text_offset)
        candidate = a32_target.find_candidate(binary, entry_address)
        assert candidate is None
        before = partial.read_bytes()
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.run(binary)
        assert all(record.function_address != entry_address for record in mutation_pass.get_records())
        binary.save()
    assert (
        partial.read_bytes()[_ENTRY_FILE_OFFSET : _ENTRY_FILE_OFFSET + 8]
        == before[_ENTRY_FILE_OFFSET : _ENTRY_FILE_OFFSET + 8]
    )

    referenced = tmp_path / "referenced"
    shutil.copyfile(_FIXTURE, referenced)
    referenced.chmod(0o755)
    with _open(referenced) as binary:
        binary.analyze("aaa")
        image = a32_target.validate_target(binary)
        assert image is not None
        cave_address = image.text_address + (_CAVE_FILE_OFFSET - image.text_offset)
        monkeypatch.setattr(a32_target, "_references", lambda _binary: {cave_address})
        before = referenced.read_bytes()
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0
        binary.save()
    assert referenced.read_bytes() == before


@pytest.mark.integration
def test_pie_loader_contract_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    data = bytearray(_FIXTURE.read_bytes())
    flags = struct.unpack_from("<I", data, 24)[0]
    struct.pack_into("<I", data, 24, flags | 0x00200000)  # MH_PIE
    target.write_bytes(data)
    target.chmod(0o755)
    before = target.read_bytes()
    with _open(target) as binary:
        binary.analyze("aaa")
        assert a32_target.validate_target(binary) is None
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0
        binary.save()
    assert target.read_bytes() == before


@pytest.mark.integration
def test_overlapping_segment_file_mappings_are_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    data = bytearray(_FIXTURE.read_bytes())
    command_count = struct.unpack_from("<I", data, 16)[0]
    cursor = 28
    text_file_offset = None
    overlapping_command = None
    for _ in range(command_count):
        command, command_size = struct.unpack_from("<II", data, cursor)
        if command == 1:
            name = data[cursor + 8 : cursor + 24].split(b"\0", 1)[0]
            file_offset, file_size = struct.unpack_from("<II", data, cursor + 32)
            if name == b"__TEXT":
                text_file_offset = file_offset
            elif file_size:
                overlapping_command = cursor
        cursor += command_size
    assert text_file_offset is not None and overlapping_command is not None
    struct.pack_into("<I", data, overlapping_command + 32, text_file_offset)
    target.write_bytes(data)
    target.chmod(0o755)
    before = target.read_bytes()
    with _open(target) as binary:
        binary.analyze("aaa")
        assert a32_target.validate_target(binary) is None
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0
        binary.save()
    assert target.read_bytes() == before
