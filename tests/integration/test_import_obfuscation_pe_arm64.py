"""Bounded emulation evidence for PE AArch64 import indirection."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_pe_arm64.exe"
_IMAGE_BASE = 0x140000000
_TEXT_RVA = 0x1000
_IAT_RVA = 0x2038
_IMPORT_STUB = 0x50000000
_STACK_BASE = 0x60000000
_RETURN_ADDRESS = 0x70000000
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B_OPCODE = 0x14000000
_ARM64_BL_OPCODE = 0x94000000


def _emulate(text: bytes, x0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, 0x4000, UC_PROT_ALL)
    emulator.mem_write(_IMAGE_BASE + _TEXT_RVA, text)
    emulator.mem_write(_IMAGE_BASE + _IAT_RVA, _IMPORT_STUB.to_bytes(8, "little"))
    emulator.mem_map(_IMPORT_STUB, 0x1000, UC_PROT_ALL)
    emulator.mem_write(_IMPORT_STUB, bytes.fromhex("400580d2c0035fd6"))
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, x0)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_IMAGE_BASE + _TEXT_RVA, _RETURN_ADDRESS, count=64)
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


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_preserves_emulated_state(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imports = mutation_pass._get_imports_pe(binary)
        expect(len(imports) == 1 and imports[0]["name"] == "GetTickCount", imports)
        imported = imports[0]
        xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(xrefs) == 1, xrefs)
        call_site = int(xrefs[0]["from"])
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size = int(text["vaddr"]), int(text["size"])
        text_data = binary.read_bytes(text_start, text_size)
        before = [_emulate(text_data, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        caves = mutation_pass._find_arm64_pe_caves(binary)
        expect(caves, "expected the guarded PE AArch64 text cave")
        stub_address = caves[0].address

        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
    text_offset = int(text["paddr"])
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    expected_changed = set(range(text_offset + call_site - text_start, text_offset + call_site - text_start + 4)) | set(
        range(text_offset + stub_address - text_start, text_offset + stub_address - text_start + 4)
    )
    call_word = int.from_bytes(mutated_text[call_site - text_start : call_site - text_start + 4], "little")
    stub_word = int.from_bytes(mutated_text[stub_address - text_start : stub_address - text_start + 4], "little")
    expect(support.supports("PE", "arm64"), support)
    expect(
        result["imports_found"] == 1
        and result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == "1f2003d5"
        and records[0]["metadata"]["stub_address"] == stub_address
        and before == after
        and [state[0][0] for state in after[::16]] == [42, 42, 42, 42]
        and call_word & _ARM64_BRANCH_MASK == _ARM64_BL_OPCODE
        and ImportTableObfuscationPass._arm64_branch_target(call_site, call_word) == stub_address
        and stub_word & _ARM64_BRANCH_MASK == _ARM64_B_OPCODE
        and ImportTableObfuscationPass._arm64_branch_target(stub_address, stub_word) == imported["address"]
        and changed <= expected_changed
        and len(original_file) == len(after_file),
        f"{result=}, {records=}, {changed=}",
    )


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    content = bytearray(_FIXTURE.read_bytes())
    content[0x408:0x40C] = bytes.fromhex("1f2003d5")
    target.write_bytes(content)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, result)
    expect(mutation_pass.get_records() == [], mutation_pass.get_records())
    expect(target.read_bytes() == before, "unguarded PE AArch64 cave rejection changed bytes")


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["imports_obfuscated"] == 0 and not records and target.read_bytes() == before,
        "zero probability must not write bytes or create import-obfuscation records",
    )


@pytest.mark.integration
@pytest.mark.parametrize("write_target", ["stub", "callsite"])
def test_pe_arm64_import_obfuscation_partial_write_restores_full_image(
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
        caves = mutation_pass._find_arm64_pe_caves(binary)
        expect(len(call_xrefs) == 1 and caves, f"fixture lacks expected import/cave: {call_xrefs=}, {caves=}")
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

    expect(failed_addresses, f"PE AArch64 mutation did not attempt the injected {write_target} write")
    expect(
        result["imports_obfuscated"] == 0 and not records and target.read_bytes() == before,
        f"partial {write_target} write must restore the complete PE image and discard mutation records",
    )


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validation_records: list[dict[str, Any]] = []
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (
                validation_records.append(record) or SimpleNamespace(passed=False)
            ),
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        result["imports_obfuscated"] == 0
        and not records
        and len(validation_records) == 1
        and target.read_bytes() == before,
        "validator rejection must restore the full PE image and discard its provisional record",
    )


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validation_records: list[dict[str, Any]] = []
    validation_error = RuntimeError("injected PE AArch64 validation failure")

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> object:
        validation_records.append(record)
        raise validation_error

    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError) as raised:
            mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        raised.value is validation_error
        and len(validation_records) == 1
        and not records
        and target.read_bytes() == before,
        "validator exception must propagate unchanged after restoring the full PE image",
    )


@pytest.mark.integration
def test_pe_arm64_import_obfuscation_rejects_mismatched_on_disk_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    header = read_pe_header(_FIXTURE)
    expect(header is not None, "fixture PE header could not be read")
    image[int(header["pe_offset"]) + 4 : int(header["pe_offset"]) + 6] = (0x1C4).to_bytes(2, "little")
    target = tmp_path / _FIXTURE.name
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        monkeypatch.setattr(
            binary,
            "get_arch_info",
            lambda: {"format": "PE32+", "machine": "ARM64", "bits": 64, "endian": "little"},
        )
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1}).apply(binary)
        binary.save()

    expect(result.get("skipped") and result.get("reason") == "unsupported architecture", result)
    expect(target.read_bytes() == before, "mismatched PE machine metadata changed the ARM64 image")


@pytest.mark.integration
@pytest.mark.parametrize("metadata", [{"invalid": True}, [None]], ids=("object", "invalid-entry"))
def test_pe_arm64_import_obfuscation_fails_closed_on_malformed_disassembly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, metadata: Any
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1})
        caves = mutation_pass._find_arm64_pe_caves(binary)
        expect(len(caves) == 1, caves)
        cave_selector = f"@ 0x{caves[0].address:x}"
        cmdj = binary.r2.cmdj

        def malformed_disassembly(query: str) -> Any:
            if query.startswith("pdj ") and cave_selector in query:
                return metadata
            return cmdj(query)

        monkeypatch.setattr(binary.r2, "cmdj", malformed_disassembly)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["imports_obfuscated"] == 0 and not records, {"result": result, "records": records})
    expect(target.read_bytes() == before, "malformed PE ARM64 disassembly authorized a cave write")
