"""Exercise ELF32 import obfuscation with a real PLT import."""

from __future__ import annotations

from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.integration.test_api_hashing_elf_x86_32 import _build_fixture, _run_with_plt_import
from tests.utils.assertions import expect

_REL32_CALL_SIZE = 5
_CALL_REL32_OPCODE = 0xE8
_X86_NOP_OPCODE = 0x90


@pytest.mark.integration
def test_elf_x86_32_import_obfuscation_preserves_real_plt_import_observables(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original = _run_with_plt_import(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 1, "seed": 20261205})
        imports = mutation_pass._get_imports_elf(binary)
        expect(any(item["name"] == "puts" for item in imports), f"real puts import not discovered: {imports!r}")
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = _run_with_plt_import(binary_path)
    expect(result["imports_obfuscated"] == 1, f"ELF32 import was not obfuscated: {result!r}")
    expect(result["call_sites_patched"] == 1, f"ELF32 call site was not redirected: {result!r}")
    expect(
        any(record["metadata"].get("import_name") == "puts" for record in records)
        and original == mutated == (42, ("puts",)),
        f"ELF32 import obfuscation changed behavior: {original=}, {mutated=}, {records=}",
    )


@pytest.mark.integration
def test_elf_x86_32_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = ImportTableObfuscationPass(config={"probability": 0.0, "max_imports": 1, "seed": 20261205})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("imports_obfuscated", 0) == 0, f"probability=0 changed an ELF32 import: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF32 import-obfuscation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the ELF32 image")


@pytest.mark.integration
def test_elf_x86_32_import_obfuscation_rolls_back_partial_callsite_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    failed_writes: list[int] = []
    mutation_pass = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 1, "seed": 20261205})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = binary.r2.cmdj("iij") or []
        puts = next((item for item in imports if item.get("name") == "puts"), None)
        expect(puts is not None, f"ELF32 fixture has no puts import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {puts['plt']}") or []
        expect(len(xrefs) == 1, f"ELF32 fixture should have one direct call site: {xrefs!r}")
        call_site = int(xrefs[0]["from"])
        original_call = binary.read_bytes(call_site, _REL32_CALL_SIZE)
        expect(
            len(original_call) == _REL32_CALL_SIZE and original_call[0] == _CALL_REL32_OPCODE,
            "ELF32 call site is not a rel32 CALL",
        )
        write_bytes = binary.write_bytes

        def partial_callsite_write(address: int, data: bytes) -> bool:
            if address == call_site and data != original_call:
                failed_writes.append(address)
                expect(write_bytes(address, data[:2]), "could not inject the partial ELF32 call-site write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_callsite_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_writes == [call_site], f"partial call-site write was not injected: {failed_writes!r}")
    expect(result.get("imports_obfuscated", 0) == 0, f"partial call-site write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial call-site failure retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial call-site failure left stub or call bytes behind")


@pytest.mark.integration
def test_elf_x86_32_import_obfuscation_rejects_non_call_reference_without_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = ImportTableObfuscationPass(config={"probability": 1.0, "max_imports": 1, "seed": 20261205})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = binary.r2.cmdj("iij") or []
        puts = next((item for item in imports if item.get("name") == "puts"), None)
        expect(puts is not None, f"ELF32 fixture has no puts import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {puts['plt']}") or []
        expect(len(xrefs) == 1, f"ELF32 fixture should have one direct call site: {xrefs!r}")
        call_site = int(xrefs[0]["from"])
        read_bytes = binary.read_bytes

        def non_call_instruction(address: int, size: int) -> bytes:
            data = read_bytes(address, size)
            if address == call_site and size == _REL32_CALL_SIZE and data:
                return bytes([_X86_NOP_OPCODE]) + data[1:]
            return data

        monkeypatch.setattr(binary, "read_bytes", non_call_instruction)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("imports_obfuscated", 0) == 0, f"invalid x86 reference was obfuscated: {result!r}")
    expect(not mutation_pass.get_records(), "invalid x86 reference retained mutation records")
    expect(binary_path.read_bytes() == original_image, "invalid x86 reference changed the ELF32 image")
