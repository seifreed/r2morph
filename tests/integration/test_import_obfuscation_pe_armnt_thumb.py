"""Bounded PE ARMNT import indirection evidence, checked with Unicorn."""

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
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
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
_CALL_RVA = 0x1000
_CAVE_RVA = 0x100A
_GUARD_RVA = 0x1008
_CALL_FILE_OFFSET = 0x400
_STUB_FILE_OFFSET = 0x40A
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
)


def _emulate(image: bytes, sections: list[dict[str, Any]], seed: int, flags: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") in {".text", ".rdata", ".reloc"}:
            file_offset = int(section["paddr"])
            address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
            size = int(section["size"])
            emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_IMPORT_STUB, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMPORT_STUB, b"\x2a\x20\x70\x47")
    emulator.mem_write(_IMAGE_BASE + _IMPORT_IAT_RVA, (_IMPORT_STUB | 1).to_bytes(4, "little"))
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x7000
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, 0x30 | (flags << 28))
    for index, register in enumerate(_REGISTERS):
        emulator.reg_write(register, (seed + index * 0x1010101) & 0xFFFFFFFF)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.emu_start(_IMAGE_BASE + _CALL_RVA + 1, _RETURN_SENTINEL, count=128)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_SP),
        emulator.reg_read(UC_ARM_REG_LR),
        emulator.reg_read(UC_ARM_REG_CPSR),
        emulator.reg_read(15),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_import_obfuscation_preserves_emulated_call(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_header = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imports = mutation_pass._get_imports_pe(binary)
        expect(len(imports) == 1 and imports[0]["name"] == "GetTickCount", imports)
        imported = imports[0]
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(call_xrefs) == 1 and pe_rva(call_xrefs[0]["from"], _IMAGE_BASE) == _CALL_RVA, call_xrefs)
        caves = mutation_pass._find_armnt_pe_caves(binary)
        expect(len(caves) == 1 and pe_rva(caves[0].address, _IMAGE_BASE) == _CAVE_RVA, caves)
        before = [_emulate(source, sections, seed, flags) for seed in (0x1234, 0x87654321) for flags in range(16)]

        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    after_image = target.read_bytes()
    after_sections = sections
    after = [_emulate(after_image, after_sections, seed, flags) for seed in (0x1234, 0x87654321) for flags in range(16)]
    changed = {offset for offset, (old, new) in enumerate(zip(source, after_image, strict=True)) if old != new}
    # .text maps RVA 0x1000 to file offset 0x400; the stub RVA 0x100A maps to 0x40A.
    expected_callsite_changes = {0x402, 0x403}
    expected_stub_changes = {0x40B, 0x40C, 0x40D}
    changed_callsite = changed & set(range(_CALL_FILE_OFFSET, _CALL_FILE_OFFSET + 4))
    changed_stub = changed & set(range(_STUB_FILE_OFFSET, _STUB_FILE_OFFSET + 4))
    call = after_image[_CALL_FILE_OFFSET : _CALL_FILE_OFFSET + 4]
    stub = after_image[_STUB_FILE_OFFSET : _STUB_FILE_OFFSET + 4]
    expect(
        (original_header or {}).get("machine") == _MACHINE_ARMNT
        and (read_pe_header(target) or {}).get("machine") == _MACHINE_ARMNT
        and result["imports_found"] == 1
        and result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == "00bf00bf"
        and pe_rva(records[0]["metadata"]["stub_address"], _IMAGE_BASE) == _CAVE_RVA
        and before == after
        and [state[0][0] for state in after[::16]] == [42, 42]
        and ImportTableObfuscationPass._thumb_wide_branch_target(_IMAGE_BASE + _CALL_RVA, call, link=True)
        == _IMAGE_BASE + _CAVE_RVA
        and ImportTableObfuscationPass._thumb_wide_branch_target(_IMAGE_BASE + _CAVE_RVA, stub, link=False)
        == pe_va(imported["address"], _IMAGE_BASE)
        and changed_callsite == expected_callsite_changes
        and changed_stub == expected_stub_changes
        and changed == changed_callsite | changed_stub
        and len(source) == len(after_image),
        f"{result=}, {records=}, {changed=}",
    )


@pytest.mark.integration
def test_pe_armnt_thumb_import_obfuscation_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    content = bytearray(_FIXTURE.read_bytes())
    content[0x408:0x40A] = b"\x00\xbf"
    target = tmp_path / _FIXTURE.name
    target.write_bytes(content)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, result)
    expect(mutation_pass.get_records() == [], mutation_pass.get_records())
    expect(target.read_bytes() == before, "unguarded PE ARMNT cave rejection changed bytes")


@pytest.mark.integration
def test_pe_armnt_thumb_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["imports_obfuscated"] == 0 and not records, {"result": result, "records": records})
    expect(target.read_bytes() == before, "probability-zero changed the full PE ARMNT image")


@pytest.mark.integration
@pytest.mark.parametrize("write_target", ("stub", "callsite"), ids=("stub", "callsite"))
def test_pe_armnt_thumb_import_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_target: str
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    failed_addresses: list[int] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imported = next(item for item in mutation_pass._get_imports_pe(binary) if item["name"] == "GetTickCount")
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        caves = mutation_pass._find_armnt_pe_caves(binary)
        expect(len(call_xrefs) == 1 and len(caves) == 1, f"fixture lacks expected call/cave: {call_xrefs=}, {caves=}")
        target_address = caves[0].address if write_target == "stub" else int(call_xrefs[0]["from"])
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address == target_address and not failed_addresses:
                failed_addresses.append(address)
                expect(write_bytes(address, data[:2]), f"could not inject partial {write_target} write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(failed_addresses, f"PE ARMNT mutation did not attempt the injected {write_target} write")
    expect(
        result["imports_obfuscated"] == 0 and not records and target.read_bytes() == before,
        f"partial {write_target} write changed the PE ARMNT image or retained a record",
    )


@pytest.mark.integration
@pytest.mark.parametrize("validation_mode", ("reject", "raise"), ids=("reject", "raise"))
def test_pe_armnt_thumb_import_obfuscation_validation_failure_restores_full_image(
    tmp_path: Path, validation_mode: str
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validation_records: list[dict[str, Any]] = []
    validation_error = RuntimeError("injected PE ARMNT validation failure")

    def validate(_binary: Binary, record: dict[str, Any]) -> Any:
        validation_records.append(record)
        if validation_mode == "raise":
            raise validation_error
        return SimpleNamespace(passed=False)

    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=validate,
        ),
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        if validation_mode == "raise":
            with pytest.raises(RuntimeError) as raised:
                mutation_pass.apply(binary)
            expect(raised.value is validation_error, "validation exception identity was not preserved")
        else:
            result = mutation_pass.apply(binary)
            expect(result["imports_obfuscated"] == 0, result)
        records = mutation_pass.get_records()
        binary.save()

    expect(len(validation_records) == 1 and not records, {"validation_records": validation_records, "records": records})
    expect(target.read_bytes() == before, "validation failure changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_import_obfuscation_rejects_mismatched_on_disk_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    header = read_pe_header(_FIXTURE)
    expect(header is not None, "fixture PE header could not be read")
    image[int(header["pe_offset"]) + 4 : int(header["pe_offset"]) + 6] = (0x8664).to_bytes(2, "little")
    target = tmp_path / _FIXTURE.name
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        monkeypatch.setattr(
            binary,
            "get_arch_info",
            lambda: {"format": "PE32", "arch": "arm", "bits": 16, "endian": "little"},
        )
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1}).apply(binary)
        binary.save()

    expect(result.get("skipped") and result.get("reason") == "unsupported architecture", result)
    expect(target.read_bytes() == before, "mismatched PE ARMNT machine metadata changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("metadata", ({"invalid": True}, [None]), ids=("object", "invalid-entry"))
def test_pe_armnt_thumb_import_obfuscation_fails_closed_on_malformed_disassembly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, metadata: Any
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        caves = mutation_pass._find_armnt_pe_caves(binary)
        expect(len(caves) == 1, caves)
        command = f"@ 0x{caves[0].address:x}"
        cmdj = binary.r2.cmdj

        def malformed_disassembly(query: str) -> Any:
            if query.startswith("pdj ") and command in query:
                return metadata
            return cmdj(query)

        monkeypatch.setattr(binary.r2, "cmdj", malformed_disassembly)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["imports_obfuscated"] == 0 and not records, {"result": result, "records": records})
    expect(target.read_bytes() == before, "malformed PE ARMNT disassembly authorized a cave write")
