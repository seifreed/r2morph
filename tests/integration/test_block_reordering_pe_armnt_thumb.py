"""Bounded PE32 ARMNT/Thumb block reordering, checked with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "block_reordering_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "812ce528ab3270997774aa86f3a1e014e9d51af76146b12a0119578a10871c0e"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_RETURN_SENTINEL = 0x600000
_ENTRY_RVA = 0x1000
_FUNCTION_SIZE = 26
_TEXT_FILE_OFFSET = 0x200
_ARMNT_BITS = 16
_ARMNT_MACHINE = 0x1C4
_EXPECTED_FAILED_WRITE_ATTEMPTS = 2
_REGISTER_IDS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)


def _emulate(image: bytes, sections: list[dict[str, Any]], value: int, flags: int) -> tuple[object, ...]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") == ".text":
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_STACK_BASE, b"\xa5" * 0x10000)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30 | (flags << 28))
    for index, register in enumerate(_REGISTER_IDS[:13]):
        emulator.reg_write(register, (index + 1) * 0x11111111)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.emu_start(_IMAGE_BASE + _ENTRY_RVA + 1, _RETURN_SENTINEL, count=128)
    registers = tuple(emulator.reg_read(register) for register in _REGISTER_IDS)
    stack = bytes(emulator.mem_read(_STACK_BASE, 0x10000))
    return registers, stack


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_preserves_emulated_state(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before_states: list[tuple[object, ...]] = []
    after_states: list[tuple[object, ...]] = []
    values = (0, 1, 0x7FFFFFFF, 0x80000000)
    flag_states = tuple(range(16))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        sections = binary.get_sections()
        before_states = [_emulate(source, sections, value, flags) for value in values for flags in flag_states]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        binary.save()

    expect(
        architecture["format"] == "PE32"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _ARMNT_BITS
        and (read_pe_header(target) or {}).get("machine") == _ARMNT_MACHINE
        and mutation_pass.get_support().supports("PE", "arm"),
        architecture,
    )
    expect(
        pe_rva(address, _IMAGE_BASE) == _ENTRY_RVA
        and size == _FUNCTION_SIZE
        and result["mutations_applied"] == 1
        and mutated_function != original_function,
        result,
    )
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        after_states = [
            _emulate(target.read_bytes(), reopened.get_sections(), value, flags)
            for value in values
            for flags in flag_states
        ]
    expect(before_states == after_states, "PE ARMNT block reordering changed machine state or stack memory")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_rejects_pc_relative_instruction_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    source[_TEXT_FILE_OFFSET + 0x6] = 0x00  # LDR r1, [pc, #0] replaces MOVS r1, #1.
    source[_TEXT_FILE_OFFSET + 0x7] = 0x49
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == source, "PC-relative Thumb input was modified")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_rejects_other_pe_machines_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    header = read_pe_header(_FIXTURE)
    if header is None:
        raise ValueError("fixture PE header could not be read")
    source[header["pe_offset"] + 4 : header["pe_offset"] + 6] = (0x1C0).to_bytes(2, "little")
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == source, "non-ARMNT PE input was modified")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARMNT block reordering: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARMNT block-reordering records")
    expect(target.read_bytes() == original, "probability=0 changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                first_changed = next(
                    index
                    for index, (old_byte, new_byte) in enumerate(zip(old, data, strict=True))
                    if old_byte != new_byte
                )
                prefix_length = first_changed + 1
                expect(prefix_length < len(data), "PE ARMNT reorder has no partial-write range")
                expect(real_write(write_address, data[:prefix_length]), "could not inject partial PE ARMNT write")
                partial_writes.append((write_address, bytes(data)))
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "PE ARMNT block reordering did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial-write reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARMNT mutation records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_unrecoverable_partial_write_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    writes = 0

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            nonlocal writes
            old = binary.read_bytes(write_address, len(data))
            writes += 1
            if writes == 1:
                first_changed = next(
                    index
                    for index, (old_byte, new_byte) in enumerate(zip(old, data, strict=True))
                    if old_byte != new_byte
                )
                expect(real_write(write_address, data[: first_changed + 1]), "could not inject partial PE ARMNT write")
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        with pytest.raises(MutationRollbackError, match="PE ARMNT Thumb block reordering could not restore"):
            mutation_pass.apply(binary)

    expect(
        writes == _EXPECTED_FAILED_WRITE_ATTEMPTS,
        "unrecoverable PE ARMNT partial write did not attempt exactly one rollback",
    )


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    session = MorphSession(tmp_path / "pe-armnt-block-reordering-validation-rejection")
    session_target = session.start(target)
    validations: list[dict[str, Any]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(session_target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "PE ARMNT block reordering did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validation-rejected PE ARMNT reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained PE ARMNT mutation records")
    expect(session_target.read_bytes() == original, "validation rejection changed the complete PE ARMNT image")
    expect(session.cleanup(), "PE ARMNT block-reordering validation session cleanup failed")


@pytest.mark.integration
def test_pe_armnt_thumb_block_reordering_validator_exception_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    session = MorphSession(tmp_path / "pe-armnt-block-reordering-validator-exception")
    session_target = session.start(target)
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})

    def raise_validation_error(_binary: Any, _record: dict[str, Any]) -> Any:
        raise ValueError("injected PE ARMNT validator exception")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(session_target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(ValueError, match="injected PE ARMNT validator exception"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained PE ARMNT mutation records")
    expect(session_target.read_bytes() == original, "validator exception changed the complete PE ARMNT image")
    expect(session.cleanup(), "PE ARMNT block-reordering exception session cleanup failed")
