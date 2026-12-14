"""Bounded PE ARMNT Thumb anti-disassembly evidence, verified with Unicorn."""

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
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_section_address, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_opaque_predicates_thumb.exe"
_FIXTURE_SHA256 = "0c206b0ea27c1e19af63e5ad60b0a81ad3d6b76c8e121cc0c352e236d99355d0"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x70000000
_STACK_SIZE = 0x10000
_RETURN_SENTINEL = 0x500000
_NOP_RVA = 0x1012
_NOP_FILE_OFFSET = 0x200 + (_NOP_RVA - 0x1000)
_NOP_PAIR = bytes.fromhex("00bf00bf")
_DECOY = bytes.fromhex("00e07047")
_REGISTERS = (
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
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _emulate(image: bytes, sections: list[dict[str, Any]], r0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") == ".text":
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    stack_before = bytes((index * 29 + 7) & 0xFF for index in range(_STACK_SIZE))
    emulator.mem_write(_STACK_BASE, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, count=128)
    return (
        *(emulator.reg_read(register) for register in _REGISTERS),
        bytes(emulator.mem_read(_STACK_BASE + 0x7FF0, 0x30)),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_preserves_emulated_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "pinned ARMNT fixture changed")
    expect(source[_NOP_FILE_OFFSET : _NOP_FILE_OFFSET + len(_NOP_PAIR)] == _NOP_PAIR)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    inputs = (0, 1, 0x12345678, 0xFFFFFFFF)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        states_before = {
            (value, flags): _emulate(source, sections, value, flags) for value in inputs for flags in range(16)
        }
        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_functions": 1})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        text = next(section for section in sections if section.get("name") == ".text")
        mutated_text = binary.read_bytes(pe_section_address(text, int(text["vaddr"]), _IMAGE_BASE), int(text["size"]))
        mutated_image = source[: int(text["paddr"])] + mutated_text + source[int(text["paddr"]) + int(text["size"]) :]
        states_after = {
            (value, flags): _emulate(mutated_image, sections, value, flags) for value in inputs for flags in range(16)
        }
        binary.save()

    final = target.read_bytes()
    expect(result["total_injections"] == 1 and len(records) == 1, f"expected one bounded decoy, got {result!r}")
    expect(records[0]["original_bytes"] == _NOP_PAIR.hex() and records[0]["mutated_bytes"] == _DECOY.hex())
    expect(states_before == states_after, "anti-disassembly changed ARMNT registers, flags, stack, or return state")
    expect(final[_NOP_FILE_OFFSET : _NOP_FILE_OFFSET + len(_DECOY)] == _DECOY)
    expect(len(final) == len(source), "anti-disassembly changed PE file size")


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_rejects_non_nops_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    source[_NOP_FILE_OFFSET + 2] = 0x01
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["total_injections"] == 0, f"non-NOP input unexpectedly changed: {result!r}")
    expect(not records, "non-NOP candidate retained anti-disassembly records")
    expect(not writes, f"non-NOP rejection attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "rejected PE ARMNT candidate was modified")


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_rejects_xref_into_decoy_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        original_cmdj = binary.r2.cmdj
        xref_queries: list[str] = []

        def cmdj_with_decoy_xref(command: str, *args: Any, **kwargs: Any) -> Any:
            if command.startswith("axtj @ "):
                xref_queries.append(command)
                # radare2 reports PE addresses differently across versions; every
                # candidate's second instruction is modeled as referenced here.
                return [{"from": _NOP_RVA}]
            return original_cmdj(command, *args, **kwargs)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_decoy_xref)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        bool(xref_queries),
        "anti-disassembly did not inspect candidate xrefs",
    )
    expect(result["total_injections"] == 0, f"referenced decoy unexpectedly changed: {result!r}")
    expect(not records, "xref rejection retained anti-disassembly records")
    expect(not writes, f"xref rejection attempted writes: {writes!r}")
    expect(target.read_bytes() == source, "candidate with an inbound decoy xref was modified")


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected an ARMNT decoy: {result!r}")
    expect(not records, "probability=0 retained anti-disassembly records")
    expect(not writes, f"probability=0 attempted PE ARMNT writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if data == _DECOY:
                write_attempts.append((address, bytes(data)))
                expect(write_bytes(address, data[:2]), "could not inject partial PE ARMNT write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(write_attempts, "fixture did not reach the Thumb decoy write")
    expect(result["total_injections"] == 0, f"partial Thumb decoy write was accepted: {result!r}")
    expect(not records, "partial-write rollback retained anti-disassembly records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_anti_disassembly_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = MorphSession(tmp_path / "pe-armnt-thumb-anti-disassembly-validation")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validations: list[dict[str, Any]] = []
    validation_images: list[bytes] = []

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")

        def reject_mutation(candidate_binary: Binary, record: dict[str, Any]) -> Any:
            validations.append(record)
            validation_images.append(candidate_binary.read_bytes(int(record["start_address"]), len(_DECOY)))
            return SimpleNamespace(passed=False)

        monkeypatch.setattr("r2morph.mutations.anti_disassembly.random.random", lambda: 0.0)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=reject_mutation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(validations, "PE ARMNT anti-disassembly did not reach validator rejection")
    expect(validation_images and all(image == _DECOY for image in validation_images))
    expect(result["total_injections"] == 0, f"rejected Thumb decoy was counted: {result!r}")
    expect(not records, "validation rejection retained anti-disassembly records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the complete PE ARMNT image")
    expect(session.cleanup(), "PE ARMNT anti-disassembly validation cleanup failed")
