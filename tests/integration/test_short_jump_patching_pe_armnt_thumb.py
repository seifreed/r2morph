"""Bounded PE32 ARMNT/Thumb conditional-branch widening evidence."""

from __future__ import annotations

import hashlib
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
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_section_address, pe_section_file_offset

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "ab1d8ac0e1d858200e05e02dfb57364b1631f16183624753bc198832f45838cb"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x500000
_BRANCH_RVA = 0x1004
_PATCH_SIZE = 6
_MACHINE_ARMNT = 0x1C4
_THUMB_BITS = 16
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
)


def _emulate(text: bytes, r0: int, nzcv: int) -> tuple[int, ...]:
    emulator_constructor: Any = getattr(unicorn, "Uc")  # noqa: B009
    emulator: Any = emulator_constructor(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMAGE_BASE + 0x1000, text)
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    stack_before = bytes((index * 37 + 11) & 0xFF for index in range(0x10000))
    emulator.mem_write(_STACK_BASE, stack_before)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, count=64)
    return (
        *tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_PC),
        bytes(emulator.mem_read(_STACK_BASE, 0x10000)),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_short_jump_patch_preserves_execution_and_image_identity(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT Thumb fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        text_start = pe_section_address(text, int(text["vaddr"]), _IMAGE_BASE)
        text_size = int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        state_inputs = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
        before = {(r0, nzcv): _emulate(original_text, r0, nzcv) for r0 in state_inputs for nzcv in range(16)}

        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        after = {(r0, nzcv): _emulate(mutated_text, r0, nzcv) for r0 in state_inputs for nzcv in range(16)}
        support = mutation_pass.get_support()
        binary.save()

    final = target.read_bytes()
    changed = {index for index, (old, new) in enumerate(zip(source, final, strict=True)) if old != new}
    final_header = read_pe_header(target)
    patch_start = pe_section_file_offset(text, _BRANCH_RVA, _IMAGE_BASE)
    patch_end = patch_start + _PATCH_SIZE
    expected_changes = {index for index in range(patch_start, patch_end) if source[index] != final[index]}
    expect(
        final_header is not None
        and final_header["machine"] == _MACHINE_ARMNT
        and architecture.get("format") == "PE32"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _THUMB_BITS
        and architecture.get("endian") == "little"
        and result["total_patched"] == 1
        and result["functions_patched"] == 1
        and len(records) == 1
        and pe_rva(int(records[0]["start_address"]), _IMAGE_BASE) == _BRANCH_RVA
        and records[0]["original_bytes"] == "03d000bf00bf"
        and records[0]["mutated_bytes"] == "01d100f002b8"
        and changed == expected_changes
        and before == after
        and len(final) == len(source)
        and support.supports("PE", "arm"),
        {"result": result, "records": records, "changed": changed, "expected_changes": expected_changes},
    )


@pytest.mark.integration
def test_pe_armnt_thumb_short_jump_patch_rejects_non_nop_slack_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        expect(binary.write_bytes(pe_section_address(text, _BRANCH_RVA + 4, _IMAGE_BASE), bytes.fromhex("0020")))
        binary.save()
    unsupported_image = target.read_bytes()

    writes: list[tuple[int, bytes]] = []
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["total_patched"] == 0
        and not mutation_pass.get_records()
        and not writes
        and target.read_bytes() == unsupported_image
    )


@pytest.mark.integration
def test_short_jump_patch_rejects_non_armnt_pe_machine_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    pe_header_offset = struct.unpack_from("<I", image, 0x3C)[0]
    struct.pack_into("<H", image, pe_header_offset + 4, 0x14C)
    target.write_bytes(image)
    unsupported_image = target.read_bytes()

    writes: list[tuple[int, bytes]] = []
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["total_patched"] == 0
        and not mutation_pass.get_records()
        and not writes
        and target.read_bytes() == unsupported_image
    )


@pytest.mark.integration
def test_pe_armnt_thumb_probability_zero_is_full_image_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    source = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": 20261207})
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARMNT short-jump records")
    expect(not writes, f"probability=0 attempted binary writes: {writes!r}")
    expect(target.read_bytes() == source, "probability=0 changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_partial_patch_write_is_rolled_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    source = target.read_bytes()
    failed = False
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        branch_address = pe_section_address(text, _BRANCH_RVA, _IMAGE_BASE)
        original_span = binary.read_bytes(branch_address, _PATCH_SIZE)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed
            if address == branch_address and data != original_span and not failed:
                failed = True
                expect(write_bytes(address, data[:2]), "could not inject Thumb partial write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(branch_address, _PATCH_SIZE) == original_span)

    expect(failed, "partial-write test did not write the replacement before rollback")
    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a mutation record")
    expect(target.read_bytes() == source, "partial-write rollback changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    source = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "PE ARMNT short-jump patch did not reach validator rejection")
    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARMNT short-jump records")
    expect(target.read_bytes() == source, "validator rejection changed the full PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    source = target.read_bytes()
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
    failure = RuntimeError("injected PE ARMNT validator failure")

    def fail_validation(*_args: Any) -> Any:
        raise failure

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError) as raised:
            mutation_pass.apply(binary)
        expect(raised.value is failure, "validator exception was not preserved")
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception rollback retained PE ARMNT short-jump records")
    expect(target.read_bytes() == source, "validator exception changed the full PE ARMNT image")


def test_thumb_wide_branch_encoder_rejects_unaligned_and_out_of_range_targets() -> None:
    encode = ShortJumpPatchingPass._encode_thumb_wide_branch
    expect(encode(0x1002, 0x1000) is not None)
    expect(encode(0x1002, 0x1001) is None)
    expect(encode(0x1002, 0x1002 + (1 << 24) + 4) is None)


def test_pe_armnt_thumb_exact_candidate_rejects_relocation_and_xref_into_slack() -> None:
    class _Candidate:
        path = _FIXTURE

        @staticmethod
        def get_arch_info() -> dict[str, Any]:
            return {"format": "PE32", "arch": "arm", "bits": 16, "endian": "little"}

        @staticmethod
        def get_sections() -> list[dict[str, Any]]:
            return [{"name": ".text", "vaddr": 0x1000, "size": 0x1000}]

        @staticmethod
        def read_bytes(address: int, size: int) -> bytes:
            return {(_BRANCH_RVA, 2): bytes.fromhex("03d0"), (_BRANCH_RVA + 2, 4): bytes.fromhex("00bf00bf")}.get(
                (address, size), b""
            )

        @staticmethod
        def get_xrefs_to(address: int) -> list[dict[str, Any]]:
            return [{"addr": 0x1002}] if address == _BRANCH_RVA + 4 else []

    candidate = {"size": 2, "reloc": False, "jump": 0x100E}
    expect(ShortJumpPatchingPass._assemble_pe_armnt_thumb_patch(_Candidate(), _BRANCH_RVA, candidate, "beq") is None)
    candidate["reloc"] = True
    expect(ShortJumpPatchingPass._assemble_pe_armnt_thumb_patch(_Candidate(), _BRANCH_RVA, candidate, "beq") is None)
    candidate["reloc"] = False
    candidate["jump"] = 0x1010
    expect(ShortJumpPatchingPass._assemble_pe_armnt_thumb_patch(_Candidate(), _BRANCH_RVA, candidate, "beq") is None)
    candidate["jump"] = 0x100E
    expect(ShortJumpPatchingPass._assemble_pe_armnt_thumb_patch(_Candidate(), _BRANCH_RVA, candidate, "bne") is None)
