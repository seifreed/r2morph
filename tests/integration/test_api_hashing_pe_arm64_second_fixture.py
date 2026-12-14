"""Independent PE32+ ARM64 fixture coverage for API hashing."""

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
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_pe_arm64_second.exe"
_FIXTURE_SHA256 = "e5de516a2e84a3a8ab605d16788a7747c7ae0bfa41e2925dfb21d378efbf433b"
_IMAGE_BASE = 0x140000000
_TEXT_RVA = 0x1000
_TEXT_SIZE = 0x200
_IAT_RVA = 0x2038
_CAVE_BRANCH_OFFSET = 0x414
_IMPORT_STUB = 0x50000000
_STACK_BASE = 0x60000000
_RETURN_ADDRESS = 0x70000000


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes]:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "independent PE ARM64 fixture changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    return target, original


def _emulate(text: bytes, x0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, 0x4000, UC_PROT_ALL)
    emulator.mem_write(_IMAGE_BASE + _TEXT_RVA, text)
    emulator.mem_write(_IMAGE_BASE + _IAT_RVA, _IMPORT_STUB.to_bytes(8, "little"))
    emulator.mem_map(_IMPORT_STUB, 0x1000, UC_PROT_ALL)
    # movz x0, #42; ret — deterministic GetTickCount stand-in.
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
    emulator.emu_start(_IMAGE_BASE + _TEXT_RVA, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _text(binary: Binary) -> tuple[int, int, bytes]:
    section = next(item for item in binary.get_sections() if item.get("name") == ".text")
    address, size = int(section["vaddr"]), int(section["size"])
    return address, size, binary.read_bytes(address, size)


@pytest.mark.integration
def test_pe_arm64_api_hashing_second_fixture_preserves_emulated_state(tmp_path: Path) -> None:
    target, original_file = _copy_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass()._find_imports(binary)
        normalized_imports = [
            {
                **item,
                "address": pe_arm64_rva(int(item["address"])),
                "xref_addresses": [pe_arm64_rva(int(address)) for address in item["xref_addresses"]],
            }
            for item in imports
        ]
        expect(
            normalized_imports
            == [
                {
                    "name": "GetTickCount",
                    "address": _TEXT_RVA + 0x7C,
                    "type": "FUNC",
                    "dll": "KERNEL32.dll",
                    "xref_addresses": [_TEXT_RVA + 0x7C, _IAT_RVA],
                }
            ],
            imports,
        )
        _text_start, _text_size, original_text = _text(binary)
        cases = [(value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        before = [_emulate(original_text, value, flags) for value, flags in cases]
        mutation_pass = APIHashingPass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        _mutated_text_start, _mutated_text_size, mutated_text = _text(binary)
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value, flags in cases]
    expect(result["imports_found"] == 1 and result["imports_hashed"] == 1 and result["imports_skipped"] == 0, result)
    expect(
        len(records) == 1
        and pe_arm64_rva(int(records[0]["metadata"]["patched_call_sites"][0]["address"], 16)) == _TEXT_RVA + 8,
        records,
    )
    expect(before == after, "independent API hashing fixture changed architectural state")
    expect([state[0][0] for state in after[::16]] == [42, 42, 42, 42])
    expect(len(after_file) == len(original_file), "independent API hashing fixture changed image layout")


@pytest.mark.integration
def test_pe_arm64_api_hashing_second_fixture_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    target, before = _copy_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass({"api_list": []})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), "empty API-list run retained API hashing records")
    expect(target.read_bytes() == before, "empty API-list run changed independent PE ARM64 fixture")


@pytest.mark.integration
def test_pe_arm64_api_hashing_second_fixture_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target, before = _copy_fixture(tmp_path)
    content = bytearray(before)
    content[_CAVE_BRANCH_OFFSET : _CAVE_BRANCH_OFFSET + 4] = bytes.fromhex("1f2003d5")
    target.write_bytes(content)
    unsafe_before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), "unsafe-cave rejection retained API hashing records")
    expect(target.read_bytes() == unsafe_before, "unsafe-cave rejection changed independent PE ARM64 fixture")


@pytest.mark.integration
def test_pe_arm64_api_hashing_second_fixture_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target, before = _copy_fixture(tmp_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = APIHashingPass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False)
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the independent API hashing rewrite")
    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained API hashing records")
    expect(target.read_bytes() == before, "validator rejection changed independent PE ARM64 fixture")


@pytest.mark.integration
def test_pe_arm64_api_hashing_second_fixture_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, before = _copy_fixture(tmp_path)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            original = binary.read_bytes(address, len(data))
            if not partial_writes and data != original:
                expect(len(data) > 1, "API hashing write is too small for a partial-write check")
                replacement = data[:1]
                expect(write_bytes(address, replacement), "could not inject partial PE ARM64 API hashing write")
                partial_writes.append((address, replacement))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "API hashing did not reach the injected partial write")
    expect(result["imports_hashed"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained API hashing records")
    expect(target.read_bytes() == before, "partial-write rollback changed the complete PE ARM64 fixture")
