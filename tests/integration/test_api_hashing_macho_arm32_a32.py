"""Bounded hash dispatch to verified Mach-O ARM32/A32 import stubs."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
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
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_macho_arm32"
_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_macho_arm32.s"
_FIXTURE_SHA256 = "c89420e61f5ef0ace5da433d9465c4067ba4514a316c17af73ae7b5a16e15d77"
_SOURCE_SHA256 = "e3614967c57c55c8792a660e128b3d46f9f5d157fe9ac5c5d9f388f85fec7d72"
_MAP_BASE = 0x1000
_MAP_SIZE = 0x5000
_STACK_BASE = 0x700000
_STOP = 0x5000
_PUTS_TARGET = 0x3000
_WRITE_TARGET = 0x3100
_PUTS_STUB = 0x500
_WRITE_STUB = 0x50C
_IMPORT_COUNT = 2
_PUTS_RETURN = 42
_WRITE_RETURN = 77
_INITIAL_R4 = 0x55555555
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
)


def _sections(binary: Binary) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    sections = binary.get_sections()
    text = next(section for section in sections if section["name"].endswith("__text"))
    stubs = next(section for section in sections if section["name"].endswith("__stubs"))
    pointers = next(section for section in sections if section["name"].endswith("__la_symbol_ptr"))
    return text, stubs, pointers


def _runtime_address(address: int, text: dict[str, Any]) -> int:
    return _MAP_BASE + int(text["paddr"]) + address - int(text["vaddr"])


def _target_code(value: int, clobber: int) -> bytes:
    words = (
        0xE3A00000 | value,
        0xE3A01000 | (clobber + 1),
        0xE3A02000 | (clobber + 2),
        0xE3A03000 | (clobber + 3),
        0xE3A0C000 | (clobber + 12),
        0xE12FFF1E,
    )
    return b"".join(word.to_bytes(4, "little") for word in words)


def _emulate(image: bytes, sections: list[dict[str, Any]]) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_MAP_BASE, _MAP_SIZE, unicorn.UC_PROT_ALL)
    text = next(section for section in sections if section["name"].endswith("__text"))
    for section in sections:
        if section.get("name", "").endswith(("__text", "__stubs", "__la_symbol_ptr")):
            offset = int(section["paddr"])
            address = _runtime_address(int(section["vaddr"]), text)
            size = int(section["size"])
            emulator.mem_write(address, image[offset : offset + size])

    pointer_section = next(section for section in sections if section["name"].endswith("__la_symbol_ptr"))
    pointer_base = _runtime_address(int(pointer_section["vaddr"]), text)
    emulator.mem_write(pointer_base, _PUTS_TARGET.to_bytes(4, "little") + _WRITE_TARGET.to_bytes(4, "little"))
    emulator.mem_write(_PUTS_TARGET, _target_code(_PUTS_RETURN, 0x90))
    emulator.mem_write(_WRITE_TARGET, _target_code(_WRITE_RETURN, 0xA0))
    emulator.mem_map(_STACK_BASE, 0x1000, unicorn.UC_PROT_ALL)

    observed_calls: list[tuple[int, int, int, int, int, int]] = []
    targets = {_PUTS_TARGET, _WRITE_TARGET}

    def record_call(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address in targets:
            observed_calls.append(
                (
                    address,
                    uc.reg_read(UC_ARM_REG_R0),
                    uc.reg_read(UC_ARM_REG_R1),
                    uc.reg_read(UC_ARM_REG_R2),
                    uc.reg_read(UC_ARM_REG_R3),
                    uc.reg_read(UC_ARM_REG_LR),
                )
            )

    emulator.hook_add(unicorn.UC_HOOK_CODE, record_call)
    initial = {
        UC_ARM_REG_R0: 0x11111111,
        UC_ARM_REG_R1: 0x22222222,
        UC_ARM_REG_R2: 0x33333333,
        UC_ARM_REG_R3: 0x44444444,
        UC_ARM_REG_R4: 0x55555555,
        UC_ARM_REG_R5: 0x66666666,
        UC_ARM_REG_R6: 0x77777777,
        UC_ARM_REG_R7: 0x88888888,
        UC_ARM_REG_R8: 0x99999999,
        UC_ARM_REG_R9: 0xAAAAAAAA,
        UC_ARM_REG_R10: 0xBBBBBBBB,
        UC_ARM_REG_R11: 0xCCCCCCCC,
        UC_ARM_REG_R12: 0xDDDDDDDD,
        UC_ARM_REG_SP: _STACK_BASE + 0x800,
        UC_ARM_REG_LR: _STOP,
    }
    for register, value in initial.items():
        emulator.reg_write(register, value)
    start = _runtime_address(int(text["vaddr"]), text)
    emulator.emu_start(start, _STOP, count=512)
    final_registers = tuple(emulator.reg_read(register) for register in _REGISTERS)
    final_pc = emulator.reg_read(UC_ARM_REG_PC)
    stack = tuple(emulator.mem_read(_STACK_BASE + 0x7F8, 8))
    return (*final_registers, final_pc), tuple(observed_calls), stack


def _emulate_unknown_hash(image: bytes, sections: list[dict[str, Any]], dispatcher: int) -> bool:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_MAP_BASE, _MAP_SIZE, unicorn.UC_PROT_ALL)
    text = next(section for section in sections if section["name"].endswith("__text"))
    for section in sections:
        if section.get("name", "").endswith(("__text", "__stubs", "__la_symbol_ptr")):
            offset = int(section["paddr"])
            address = _runtime_address(int(section["vaddr"]), text)
            emulator.mem_write(address, image[offset : offset + int(section["size"])])
    pointer_section = next(section for section in sections if section["name"].endswith("__la_symbol_ptr"))
    pointer_base = _runtime_address(int(pointer_section["vaddr"]), text)
    emulator.mem_write(pointer_base, _PUTS_TARGET.to_bytes(4, "little") + _WRITE_TARGET.to_bytes(4, "little"))
    emulator.mem_write(_PUTS_TARGET, _target_code(_PUTS_RETURN, 0x90))
    emulator.mem_write(_WRITE_TARGET, _target_code(_WRITE_RETURN, 0xA0))
    emulator.mem_map(_STACK_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_R12, 0xDEADBEEF)
    hit_target = False

    def record_target(_uc: Any, address: int, _size: int, _data: Any) -> None:
        nonlocal hit_target
        if address in {_PUTS_TARGET, _WRITE_TARGET}:
            hit_target = True

    emulator.hook_add(unicorn.UC_HOOK_CODE, record_target)
    try:
        emulator.emu_start(dispatcher, _STOP, count=128)
    except unicorn.UcError:
        return not hit_target
    return False


@pytest.mark.integration
def test_macho_arm32_a32_api_hash_dispatch_preserves_calls_and_selects_imports(
    tmp_path: Path,
) -> None:
    original_file = _FIXTURE.read_bytes()
    source = _SOURCE.read_bytes()
    expect(
        hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "fixture digest changed",
    )
    expect(
        hashlib.sha256(source).hexdigest() == _SOURCE_SHA256,
        "fixture source digest changed",
    )
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text, stubs, pointers = _sections(binary)
        imports = APIHashingPass({"api_list": ["puts", "write"]})._find_imports(binary)
        before_state = _emulate(original_file, [text, stubs, pointers])
        rebased_sections = [
            dict(section, vaddr=int(section["vaddr"]) + 0x100000000) for section in (text, stubs, pointers)
        ]
        expect(
            _emulate(original_file, rebased_sections) == before_state,
            "emulation changed when radare2 reported preferred absolute VAs",
        )
        mutation_pass = APIHashingPass({"api_list": ["puts", "write"]})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_sections = _sections(binary)
        binary.save()

    mutated_file = target.read_bytes()
    after_state = _emulate(mutated_file, list(updated_sections))
    record = records[0] if records else {}
    start = int(record.get("start_address", 0))
    cave_offset = int(text["paddr"]) + start - int(text["vaddr"])
    allowed_offsets = set(range(cave_offset, cave_offset + len(record.get("mutated_bytes", "")) // 2))
    expected_calls = (
        (_PUTS_TARGET, 11, 22, 33, 44, _runtime_address(int(text["vaddr"]) + 0x18, text)),
        (_WRITE_TARGET, 55, 66, 77, 88, _runtime_address(int(text["vaddr"]) + 0x2C, text)),
    )
    site_records = record.get("metadata", {}).get("patched_call_sites", [])
    for site in site_records:
        address = int(site["address"], 16)
        offset = int(text["paddr"]) + address - int(text["vaddr"])
        allowed_offsets.update(range(offset, offset + 4))
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_file, mutated_file, strict=True))
        if before != after
    }
    pass_instance = APIHashingPass({"api_list": ["puts", "write"]})
    checks = {
        "fixture contains two recognized Mach-O ARMv7 imports": len(imports) == _IMPORT_COUNT
        and [item["name"] for item in imports] == ["puts", "write"],
        "A32 target is declared and both imports are routed through one dispatcher": (
            pass_instance.get_support().supports("Mach-O", "arm")
        )
        and result["architecture"] == "arm32-a32-dispatch"
        and result["imports_hashed"] == _IMPORT_COUNT
        and record.get("metadata", {}).get("dispatch") == "known-import-hash-table"
        and len(site_records) == _IMPORT_COUNT,
        "Unicorn proves r12 hash selection, arguments, LR, returns, registers, and stack": before_state == after_state
        and before_state[1] == after_state[1] == expected_calls
        and after_state[0][0] == _WRITE_RETURN
        and after_state[0][4] == _INITIAL_R4
        and after_state[0][-1] == _STOP,
        "unknown runtime hash traps instead of entering either import": _emulate_unknown_hash(
            mutated_file,
            list(updated_sections),
            _runtime_address(start + 24, text),
        ),
        "only the guarded cave and the two A32 BL instructions changed": bool(changed_offsets)
        and changed_offsets <= allowed_offsets,
        "Mach-O headers, import metadata, and file size remain unchanged": len(original_file) == len(mutated_file)
        and original_file[:28] == mutated_file[:28]
        and original_file[4096:4104] == mutated_file[4096:4104],
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "record": record})


@pytest.mark.integration
def test_macho_arm32_api_hashing_ignores_non_executable_import_xrefs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    find_xrefs = APIHashingPass._find_import_xrefs

    def include_data_xref(binary: Any, imported: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str]]:
        xrefs, diagnostics = find_xrefs(binary, imported)
        if imported["name"] == "puts":
            xrefs = [{"from": 0x10B8, "type": "NULL", "perm": "r--"}, *xrefs]
        return xrefs, diagnostics

    monkeypatch.setattr(APIHashingPass, "_find_import_xrefs", staticmethod(include_data_xref))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts", "write"]}).apply(binary)

    expect(result["imports_hashed"] == _IMPORT_COUNT, f"non-executable xref blocked API hashing: {result!r}")


@pytest.mark.integration
def test_macho_arm32_import_stub_accepts_radare2_address_domains(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        imports = mutation._find_imports(binary)
        metadata = mutation._macho_arm32_metadata(binary)
    expect(len(imports) == _IMPORT_COUNT, f"unexpected Mach-O ARM32 imports: {imports!r}")
    expect(metadata is not None, "fixture did not produce bounded Mach-O ARM32 metadata")
    if metadata is None:
        return
    base = min(int(segment["vmaddr"]) for segment in metadata["segments"])
    for ordinal, imported in enumerate(imports):
        runtime = APIHashingPass._macho_arm32_runtime_address(metadata, _PUTS_STUB if ordinal == 0 else _WRITE_STUB)
        expect(runtime is not None, f"could not resolve preferred import VA for {imported!r}")
        if runtime is None:
            continue
        for address in (int(imported["address"]), _PUTS_STUB if ordinal == 0 else _WRITE_STUB, runtime, runtime - base):
            resolved = APIHashingPass._macho_arm32_import_stub(
                metadata, {**imported, "ordinal": ordinal, "address": address}
            )
            expect(resolved == runtime, f"Mach-O import address domain {address:#x} did not resolve: {resolved!r}")


@pytest.mark.integration
def test_macho_arm32_api_hash_branch_target_accepts_radare2_address_domains(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        imports = mutation._find_imports(binary)
        metadata = mutation._macho_arm32_metadata(binary)
    expect(len(imports) == _IMPORT_COUNT, f"unexpected Mach-O ARM32 imports: {imports!r}")
    expect(metadata is not None, "fixture did not produce bounded Mach-O ARM32 metadata")
    if metadata is None:
        return

    image_base = min(int(segment["vmaddr"]) for segment in metadata["segments"])
    for ordinal, imported in enumerate(imports):
        verified_import = {**imported, "ordinal": ordinal}
        runtime_stub = mutation._macho_arm32_import_stub(metadata, verified_import)
        expect(runtime_stub is not None, f"could not resolve import stub for {imported!r}")
        if runtime_stub is None:
            continue
        for branch_target in {int(imported["address"]), runtime_stub, runtime_stub - image_base}:
            expect(
                mutation._macho_arm32_branch_targets_import(metadata, verified_import, branch_target),
                f"valid import target domain {branch_target:#x} was rejected for {imported!r}",
            )
        expect(
            not mutation._macho_arm32_branch_targets_import(metadata, verified_import, runtime_stub + 4),
            f"unrelated branch target was accepted for {imported!r}",
        )


@pytest.mark.integration
def test_macho_arm32_api_hashing_failure_results_keep_architecture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass({"api_list": ["puts", "write"]})._find_imports(binary)
        mutation = APIHashingPass({"api_list": ["puts", "write"]})
        monkeypatch.setattr(APIHashingPass, "_macho_arm32_import_stub", staticmethod(lambda _metadata, _imported: None))
        result = mutation._apply_macho_arm32_hashed_imports(binary, imports)

    expect(result["architecture"] == "arm32-a32-dispatch", f"missing target metadata: {result!r}")
    expect(result["imports_hashed"] == 0 and result["imports_skipped"] == _IMPORT_COUNT)


@pytest.mark.integration
def test_macho_arm32_api_hashing_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text, _stubs, _pointers = _sections(binary)
        cave_start = int(text["vaddr"]) + 0x34
        expect(binary.write_bytes(cave_start, b"\0\0\0\0"), "failed to corrupt guarded cave")
        binary.save()
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts", "write"]}).apply(binary)
        binary.save()
    expect(target.read_bytes() == before and result["imports_hashed"] == 0)


@pytest.mark.integration
def test_macho_arm32_api_hashing_rejects_non_executable_macho_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    data = bytearray(_FIXTURE.read_bytes())
    data[12:16] = (1).to_bytes(4, "little")  # MH_OBJECT
    target.write_bytes(data)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts", "write"]}).apply(binary)
        binary.save()
    expect(target.read_bytes() == before and result["imports_hashed"] == 0)


@pytest.mark.integration
def test_macho_arm32_api_hashing_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation = APIHashingPass({"api_list": []})
    write_calls: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def unexpected_write(address: int, data: bytes) -> bool:
            write_calls.append((address, data))
            return original_write(address, data)

        binary.write_bytes = unexpected_write  # type: ignore[method-assign]
        result = mutation.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"empty API list hashed imports: {result!r}")
    expect(not write_calls, f"empty API list attempted writes: {write_calls!r}")
    expect(not mutation.get_records(), "empty API list retained mutation records")
    expect(target.read_bytes() == before, "empty API list changed the full Mach-O image")


@pytest.mark.parametrize("fail_write_number", (1, 2, 3), ids=("dispatcher", "first-call", "second-call"))
@pytest.mark.integration
def test_macho_arm32_api_hashing_partial_write_restores_full_image(tmp_path: Path, fail_write_number: int) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation = APIHashingPass({"api_list": ["puts", "write"]})
    write_calls: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            write_calls.append((address, data))
            if len(write_calls) == fail_write_number:
                # Simulate a writer that modifies a prefix before reporting failure.
                expect(len(data) > 1, "expected a multi-byte transactional write")
                original_write(address, data[: len(data) // 2])
                return False
            return original_write(address, data)

        binary.write_bytes = partial_write  # type: ignore[method-assign]
        result = mutation.apply(binary)
        binary.save()

    expect(len(write_calls) >= fail_write_number, f"failure injection was not reached: {len(write_calls)} writes")
    expect(result["imports_hashed"] == 0, f"partial API-hashing write was counted: {result!r}")
    expect(not mutation.get_records(), "partial API-hashing write retained mutation records")
    expect(target.read_bytes() == before, "partial API-hashing write did not restore the full Mach-O image")


@pytest.mark.integration
def test_macho_arm32_api_hashing_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation = APIHashingPass({"api_list": ["puts", "write"]})
    validations: list[dict[str, Any]] = []
    mutation._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False))
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        binary.save()

    expect(len(validations) == 1, f"validator did not inspect exactly one transaction: {validations!r}")
    expect(result["imports_hashed"] == 0, f"validator-rejected API hashing was counted: {result!r}")
    expect(not mutation.get_records(), "validator rejection retained API-hashing records")
    expect(target.read_bytes() == before, "validator rejection did not restore the full Mach-O image")


@pytest.mark.integration
def test_macho_arm32_api_hashing_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation = APIHashingPass({"api_list": ["puts", "write"]})

    def fail_validation(_binary: Binary, _record: dict[str, Any]) -> Any:
        raise OSError("injected validation failure")

    mutation._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation.apply(binary)
        binary.save()

    expect(not mutation.get_records(), "validator exception retained API-hashing records")
    expect(target.read_bytes() == before, "validator exception did not restore the full Mach-O image")
