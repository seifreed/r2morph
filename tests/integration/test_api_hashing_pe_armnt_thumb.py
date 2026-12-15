"""Bounded PE32 ARMNT API hashing, checked against an imported call in Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import capstone
import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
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
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "c0d968cb7f4d5f0dc8df1d28581ea6bfe5019f801a99b138d04e6f827ab76ee6"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x700000
_IMPORT_STUB = 0x500000
_IMPORT_IAT_RVA = 0x2030
_RETURN_SENTINEL = 0x600000
_TEB = 0x900000
_PEB = 0x908000
_LDR = 0x90A000
_LDR_ENTRY = 0x90C000
_KERNEL32_BASE = 0x800000
_MODULE_IMAGE_SIZE = 0x10000
_CALL_RVA = 0x1000
_CAVE_RVA = 0x100A
_GUARD_RVA = 0x1008
_MACHINE_ARMNT = 0x1C4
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


def _emulate(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, ...]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") in {".text", ".rdata", ".reloc"}:
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    _install_loader_context(emulator)
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)

    disassembler = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    tpidr_read = False

    def provide_arm_teb(machine: unicorn.Uc, address: int, size: int, _data: object) -> None:
        nonlocal tpidr_read
        instruction = next(disassembler.disasm(bytes(machine.mem_read(address, size)), address), None)
        reads_tpidr = (
            instruction is not None
            and instruction.mnemonic == "mrc"
            and "c13" in instruction.op_str
            and "#2" in instruction.op_str
        )
        if reads_tpidr:
            tpidr_read = True
        elif tpidr_read:
            machine.reg_write(UC_ARM_REG_R0, _TEB)
            tpidr_read = False

    emulator.hook_add(unicorn.UC_HOOK_CODE, provide_arm_teb)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, timeout=1_000_000, count=100_000)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


def _install_loader_context(emulator: unicorn.Uc) -> None:
    emulator.mem_map(_IMPORT_STUB, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMPORT_STUB, b"\x2a\x20\x70\x47")  # movs r0, #42; bx lr
    emulator.mem_write(_IMAGE_BASE + _IMPORT_IAT_RVA, (_IMPORT_STUB | 1).to_bytes(4, "little"))
    emulator.mem_map(_TEB, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_KERNEL32_BASE, _MODULE_IMAGE_SIZE, unicorn.UC_PROT_ALL)
    _put(emulator, _TEB + 0x30, _PEB, 4)
    _put(emulator, _PEB + 0x0C, _LDR, 4)
    list_head = _LDR + 0x14
    link = _LDR_ENTRY + 0x08
    _put(emulator, list_head, link, 4)
    _put(emulator, link, list_head, 4)
    _put(emulator, link + 0x10, _KERNEL32_BASE, 4)
    module_name = "KERNEL32.DLL".encode("utf-16le")
    _put(emulator, link + 0x24, len(module_name), 2)
    _put(emulator, link + 0x28, link + 0x80, 4)
    emulator.mem_write(link + 0x80, module_name)
    _put(emulator, _KERNEL32_BASE + 0x3C, 0x100, 4)
    _put(emulator, _KERNEL32_BASE + 0x100 + 0x78, 0x500, 4)
    _put(emulator, _KERNEL32_BASE + 0x100 + 0x7C, 0x300, 4)
    export = _KERNEL32_BASE + 0x500
    _put(emulator, export + 0x14, 1, 4)
    _put(emulator, export + 0x18, 1, 4)
    _put(emulator, export + 0x1C, 0x600, 4)
    _put(emulator, export + 0x20, 0x620, 4)
    _put(emulator, export + 0x24, 0x640, 4)
    _put(emulator, _KERNEL32_BASE + 0x600, 0x1000, 4)
    _put(emulator, _KERNEL32_BASE + 0x620, 0x700, 4)
    _put(emulator, _KERNEL32_BASE + 0x640, 0, 2)
    emulator.mem_write(_KERNEL32_BASE + 0x700, b"GetTickCount\0")
    emulator.mem_write(_KERNEL32_BASE + 0x1000, b"\x2a\x20\x70\x47")


def _put(machine: unicorn.Uc, address: int, value: int, size: int) -> None:
    machine.mem_write(address, value.to_bytes(size, "little"))


def test_pe_armnt_thumb_api_hashing_preserves_imported_call_observables(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "API hashing PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_header = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        original = _emulate(source, sections)
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        mutated_state = _emulate(mutated, reopened.get_sections())
    changed = {index for index, (before, after) in enumerate(zip(source, mutated, strict=True)) if before != after}
    text_file_offset = 0x400  # .text starts at RVA 0x1000 and file offset 0x400 in this linked fixture.
    expected_regions = set(range(text_file_offset + _CALL_RVA - 0x1000, text_file_offset + _CALL_RVA - 0x1000 + 4))
    resolver_size = len(records[0]["mutated_bytes"]) // 2 if records else 0
    expected_regions.update(
        range(text_file_offset + _CAVE_RVA - 0x1000, text_file_offset + _CAVE_RVA - 0x1000 + resolver_size)
    )
    expect(
        original_header is not None
        and original_header["machine"] == _MACHINE_ARMNT
        and result["imports_hashed"] == 1
        and result["architecture"] == "armnt"
        and len(records) == 1
        and pe_rva(int(records[0]["metadata"]["patched_call_sites"][0]["address"], 16), _IMAGE_BASE) == _CALL_RVA
        and original[:12] + original[13:] == mutated_state[:12] + mutated_state[13:]
        and changed
        and changed <= expected_regions,
        (
            "PE ARMNT API hashing changed callee-saved state or wrote outside the call and cave: "
            f"result={result!r}, records={len(records)}, original={original!r}, mutated={mutated_state!r}"
        ),
    )


def test_pe_armnt_thumb_api_hashing_rejects_unproven_cave_without_writes(tmp_path: Path) -> None:
    source = bytearray(_FIXTURE.read_bytes())
    source[0x400 + _GUARD_RVA - 0x1000 : 0x400 + _GUARD_RVA - 0x1000 + 2] = b"\x00\xbf"
    target = tmp_path / _FIXTURE.name
    target.write_bytes(source)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0 and target.read_bytes() == source, "unverified Thumb cave was modified")


def test_pe_armnt_thumb_api_hashing_with_no_selected_apis_is_a_zero_candidate_noop(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": []})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["imports_hashed"] == 0 and not records and target.read_bytes() == source,
        "zero selected API candidates must not write bytes or create mutation records",
    )


@pytest.mark.parametrize("failed_address", [_CAVE_RVA, _CALL_RVA], ids=("stub", "callsite"))
def test_pe_armnt_thumb_api_hashing_rolls_back_partial_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failed_address: int
) -> None:
    source = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes
        injected = False
        attempted_writes: list[int] = []

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal injected
            attempted_writes.append(address)
            if address in (failed_address, _IMAGE_BASE + failed_address) and not injected:
                injected = True
                original_write(address, data[:2])
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        injected and result["imports_hashed"] == 0 and not records and target.read_bytes() == source,
        (
            f"partial write at 0x{failed_address:x} must roll back the complete image and mutation records; "
            f"injected={injected}, attempted_writes={attempted_writes!r}, result={result!r}, records={records!r}, "
            f"image_restored={target.read_bytes() == source}"
        ),
    )


def test_pe_armnt_thumb_api_hashing_rolls_back_validator_rejection(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    seen_records: list[dict[str, Any]] = []

    class RejectingValidator:
        def validate_mutation(self, _binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            seen_records.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        mutation_pass.bind_runtime(validation_manager=RejectingValidator())
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["imports_hashed"] == 0 and not records and len(seen_records) == 1 and target.read_bytes() == source,
        "validator rejection must restore the complete image and discard the provisional record",
    )


def test_pe_armnt_thumb_api_hashing_rolls_back_validator_exception(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    class FailingValidator:
        def validate_mutation(self, _binary: Binary, _record: dict[str, Any]) -> ValidationOutcome:
            raise RuntimeError("validator unavailable")

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": ["GetTickCount"]})
        mutation_pass.bind_runtime(validation_manager=FailingValidator())
        with pytest.raises(RuntimeError, match="validator unavailable"):
            mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(not records and target.read_bytes() == source, "validator exception must restore the complete image")
