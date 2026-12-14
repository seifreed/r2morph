"""Executable equivalence evidence for the bounded PE ARMNT Thumb VM backend."""

# Pytest assertions are the intended assertion mechanism in this integration test.
# ruff: noqa: S101

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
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
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.code_virtualization_arm32 import (
    apply_thumb_vm_patch,
    build_thumb_vm_patch,
)
from r2morph.platform.pe_handler import PEHandler
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_virtualization_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "1cb309a49281ba1efa8fd37ab6847c4395497909a4abfbff8afc1ce0c9b37c3e"
_IMAGE_BASE = 0x400000
_ENTRY_RVA = 0x1000
_ARMNT_MACHINE = 0x1C4
_ENTRY_PATCH_SIZE = 4
_FUNCTION_SIZE = 6
_ENTRY = _IMAGE_BASE + 0x1000
_CONTINUATION = _ENTRY + 4
_CAVE = _IMAGE_BASE + 0x1008
_CONTINUATION_RVA = _ENTRY_RVA + 4
_CAVE_RVA = 0x1008
_VM_STUB_SIZE = 36
_STACK = 0x700000
_RETURN = 0x800000
_CALLEE_SAVED = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
_CALLER_SAVED = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12)


def _fixed_image_copy(path: Path) -> bytes:
    image = bytearray(_FIXTURE.read_bytes())
    pe_offset = int.from_bytes(image[0x3C:0x40], "little")
    coff_characteristics = int.from_bytes(image[pe_offset + 22 : pe_offset + 24], "little")
    image[pe_offset + 22 : pe_offset + 24] = (coff_characteristics | 0x0001).to_bytes(2, "little")
    optional = pe_offset + 24
    dll_characteristics = int.from_bytes(image[optional + 70 : optional + 72], "little")
    image[optional + 70 : optional + 72] = (dll_characteristics & ~0x0040).to_bytes(2, "little")
    path.write_bytes(image)
    return bytes(image)


def _r2_address(binary: Binary, rva: int) -> int:
    """Map a PE RVA into the address space exposed by this platform's radare2."""
    bias = CodeVirtualizationPass._pe_armnt_r2_address_bias(binary, _IMAGE_BASE)
    assert bias in {0, _IMAGE_BASE}
    return rva + bias


def _emulate(text: bytes, immediate: int, *, virtualized: bool) -> tuple[int, ...]:
    image = bytearray(text)
    if not virtualized:
        image[:2] = (0x2000 | immediate).to_bytes(2, "little")
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMAGE_BASE + 0x1000, bytes(image))
    emulator.mem_map(_STACK, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN, 0x1000, unicorn.UC_PROT_ALL)
    for index, register in enumerate((*_CALLER_SAVED, *_CALLEE_SAVED)):
        emulator.reg_write(register, 0x11111111 * (index + 1))
    emulator.reg_write(UC_ARM_REG_SP, _STACK + 0x8000)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN | 1)
    emulator.emu_start(_ENTRY | 1, _RETURN, count=128)
    return (
        int(emulator.reg_read(UC_ARM_REG_R0)),
        *(int(emulator.reg_read(register)) for register in _CALLEE_SAVED),
        int(emulator.reg_read(UC_ARM_REG_SP)),
        int(emulator.reg_read(UC_ARM_REG_LR)),
    )


@pytest.mark.integration
@pytest.mark.parametrize("immediate", (0, 1, 42, 127, 128, 255))
def test_armnt_thumb_vm_executes_real_bytecode_equivalent_to_native_movs(immediate: int) -> None:
    source = _FIXTURE.read_bytes()
    assert hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256
    header = read_pe_header(_FIXTURE)
    assert header is not None
    assert header["machine"] == _ARMNT_MACHINE and header["image_base"] == _IMAGE_BASE
    assert int(header["entry_point"]) & ~1 == _ENTRY_RVA
    handler = PEHandler(_FIXTURE)
    section = next(item for item in handler.get_sections() if item["name"] == ".text")
    assert int(section["characteristics"]) & 0x20000000  # IMAGE_SCN_MEM_EXECUTE.
    original_text = bytearray(source[int(section["offset"]) : int(section["offset"]) + 0x206])
    original_text[:2] = (0x2000 | immediate).to_bytes(2, "little")
    cave_original = bytes(original_text[8 : 8 + 36])
    patch = build_thumb_vm_patch(
        entry_address=_ENTRY_RVA,
        continuation_address=_CONTINUATION_RVA,
        cave_address=_CAVE_RVA,
        runtime_bias=_IMAGE_BASE,
        entry_original=bytes(original_text[:4]),
        cave_original=cave_original,
    )
    assert patch is not None
    original = _emulate(bytes(original_text), immediate, virtualized=False)
    mutable_binary = _MemoryBinary(patch)
    assert apply_thumb_vm_patch(mutable_binary, patch)
    patched_entry = mutable_binary.read_bytes(_ENTRY_RVA, 4)
    patched_cave = mutable_binary.read_bytes(_CAVE_RVA, len(patch.cave_replacement))
    original_text[:4] = patched_entry
    original_text[8 : 8 + len(patch.cave_replacement)] = patched_cave
    patched_image = bytearray(source)
    section_file_offset = int(section["offset"])
    patched_image[section_file_offset : section_file_offset + 4] = patched_entry
    patched_image[section_file_offset + 8 : section_file_offset + 8 + len(patched_cave)] = patched_cave
    changed = {
        index for index, (before, after) in enumerate(zip(source, patched_image, strict=True)) if before != after
    }
    allowed = set(range(section_file_offset, section_file_offset + 4)) | set(
        range(section_file_offset + 8, section_file_offset + 8 + len(patched_cave))
    )
    assert changed and changed <= allowed
    assert len(patched_image) == len(source)
    virtualized = _emulate(bytes(original_text), immediate, virtualized=True)
    assert virtualized == original


@pytest.mark.parametrize("r2_bias", (0, _IMAGE_BASE))
def test_armnt_thumb_r2_address_bias_accepts_rva_and_preferred_base_va(r2_bias: int) -> None:
    class FakeR2:
        def cmdj(self, command: str) -> list[dict[str, Any]]:
            assert command == "iSj"
            return [{"name": ".text", "vaddr": _ENTRY_RVA + r2_bias}]

    class FakeBinary:
        path = _FIXTURE
        r2 = FakeR2()

    assert CodeVirtualizationPass._pe_armnt_r2_address_bias(FakeBinary(), _IMAGE_BASE) == r2_bias


def test_armnt_thumb_r2_address_bias_rejects_mismatched_section_coordinates() -> None:
    class FakeR2:
        def cmdj(self, command: str) -> list[dict[str, Any]]:
            assert command == "iSj"
            return [{"name": ".text", "vaddr": _ENTRY_RVA + 0x200000}]

    class FakeBinary:
        path = _FIXTURE
        r2 = FakeR2()

    assert CodeVirtualizationPass._pe_armnt_r2_address_bias(FakeBinary(), _IMAGE_BASE) is None


def test_armnt_thumb_vm_rejects_bad_entry_cave_and_unreachable_branch_without_changes() -> None:
    native = bytes.fromhex("2a2000bf")
    cave = bytes.fromhex("00bf") * 36
    assert (
        build_thumb_vm_patch(
            entry_address=_ENTRY_RVA,
            continuation_address=_CONTINUATION_RVA,
            cave_address=_CAVE_RVA,
            runtime_bias=_IMAGE_BASE,
            entry_original=bytes.fromhex("2a2000be"),
            cave_original=cave,
        )
        is None
    )
    assert (
        build_thumb_vm_patch(
            entry_address=_ENTRY_RVA,
            continuation_address=_CONTINUATION_RVA,
            cave_address=_CAVE_RVA,
            runtime_bias=_IMAGE_BASE,
            entry_original=native,
            cave_original=bytes.fromhex("00bf") * 17 + bytes.fromhex("0020") + bytes.fromhex("00bf") * 18,
        )
        is None
    )
    assert (
        build_thumb_vm_patch(
            entry_address=_ENTRY_RVA,
            continuation_address=_CONTINUATION_RVA,
            cave_address=_ENTRY_RVA + (1 << 25),
            runtime_bias=_IMAGE_BASE,
            entry_original=native,
            cave_original=cave,
        )
        is None
    )


def test_armnt_thumb_vm_patch_is_equivalent_for_rva_and_preferred_base_va() -> None:
    entry = bytes.fromhex("2a2000bf")
    cave = bytes.fromhex("00bf") * 18
    rva_patch = build_thumb_vm_patch(
        entry_address=_ENTRY_RVA,
        continuation_address=_CONTINUATION_RVA,
        cave_address=_CAVE_RVA,
        runtime_bias=_IMAGE_BASE,
        entry_original=entry,
        cave_original=cave,
    )
    va_patch = build_thumb_vm_patch(
        entry_address=_ENTRY,
        continuation_address=_CONTINUATION,
        cave_address=_CAVE,
        runtime_bias=0,
        entry_original=entry,
        cave_original=cave,
    )
    assert rva_patch is not None and va_patch is not None
    assert rva_patch.entry_replacement == va_patch.entry_replacement
    assert rva_patch.cave_replacement == va_patch.cave_replacement


class _MemoryBinary:
    def __init__(self, patch: Any, *, fail_write_at: int | None = None):
        self.memory = {
            patch.entry_address: bytearray(patch.entry_original),
            patch.cave_address: bytearray(patch.cave_original),
        }
        self.write_count = 0
        self.fail_write_at = fail_write_at

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.memory[address][:size])

    def write_bytes(self, address: int, value: bytes) -> bool:
        self.write_count += 1
        if self.write_count == self.fail_write_at:
            return False
        self.memory[address][: len(value)] = value
        return True


def test_armnt_thumb_vm_patch_rolls_back_after_entry_write_failure() -> None:
    patch = build_thumb_vm_patch(
        entry_address=_ENTRY_RVA,
        continuation_address=_CONTINUATION_RVA,
        cave_address=_CAVE_RVA,
        runtime_bias=_IMAGE_BASE,
        entry_original=bytes.fromhex("2a2000bf"),
        cave_original=bytes.fromhex("00bf") * 18,
    )
    assert patch is not None
    binary = _MemoryBinary(patch, fail_write_at=2)
    assert not apply_thumb_vm_patch(binary, patch)
    assert binary.read_bytes(_ENTRY_RVA, 4) == patch.entry_original
    assert binary.read_bytes(_CAVE_RVA, len(patch.cave_original)) == patch.cave_original


def test_armnt_thumb_vm_patch_applies_both_ranges_and_rejects_stale_bytes() -> None:
    patch = build_thumb_vm_patch(
        entry_address=_ENTRY_RVA,
        continuation_address=_CONTINUATION_RVA,
        cave_address=_CAVE_RVA,
        runtime_bias=_IMAGE_BASE,
        entry_original=bytes.fromhex("2a2000bf"),
        cave_original=bytes.fromhex("00bf") * 18,
    )
    assert patch is not None
    binary = _MemoryBinary(patch)
    assert apply_thumb_vm_patch(binary, patch)
    assert binary.read_bytes(_ENTRY_RVA, 4) == patch.entry_replacement
    assert binary.read_bytes(_CAVE_RVA, len(patch.cave_replacement)) == patch.cave_replacement
    stale = _MemoryBinary(patch)
    stale.memory[_ENTRY_RVA][0] ^= 0x01
    before = {address: bytes(data) for address, data in stale.memory.items()}
    assert not apply_thumb_vm_patch(stale, patch)
    assert {address: bytes(data) for address, data in stale.memory.items()} == before


@pytest.mark.integration
def test_public_pass_virtualizes_only_complete_fixed_base_armnt_function(tmp_path: Path) -> None:
    path = tmp_path / _FIXTURE.name
    original_image = _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        sections = binary.r2.cmdj("iSj")
        text = next(section for section in sections if section.get("name") == ".text")
        entry_address = _r2_address(binary, _ENTRY_RVA)
        original_text = binary.read_bytes(entry_address, int(text["size"]))
        original_state = _emulate(original_text, 42, virtualized=False)
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        expect(result["functions_virtualized"] == 1)
        records = mutation_pass.get_records()
        expect(len(records) == 1)
        expect(records[0].metadata["candidate_proof"] == "complete_single_block_movs_nop_bx_lr")
        expect(records[0].metadata["runtime_base"] == _IMAGE_BASE)
        patched_text = binary.read_bytes(entry_address, int(text["size"]))
        patched_state = _emulate(patched_text, 42, virtualized=True)
        expect(patched_state == original_state)
        expect(patched_text[:4] != original_text[:4])
        expect(patched_text[8 : 8 + _VM_STUB_SIZE] != original_text[8 : 8 + _VM_STUB_SIZE])
        changed_ranges = [(0, 4), (8, 8 + _VM_STUB_SIZE)]
        changed = {
            index
            for index, (before, after) in enumerate(zip(original_text, patched_text, strict=True))
            if before != after
        }
        expect(changed and all(any(start <= index < end for start, end in changed_ranges) for index in changed))
        expect(len(path.read_bytes()) == len(original_image))


@pytest.mark.integration
def test_public_pass_rejects_partial_function_and_relocatable_loader_without_mutation(tmp_path: Path) -> None:
    partial_path = tmp_path / "partial.exe"
    fixed_image = bytearray(_fixed_image_copy(partial_path))
    text_offset = int(PEHandler(partial_path).get_sections()[0]["offset"])
    fixed_image[text_offset + 2 : text_offset + 4] = bytes.fromhex("0121")  # MOVS r1,#1, not the supported NOP.
    partial_path.write_bytes(fixed_image)
    with Binary(partial_path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        before = binary.read_bytes(entry_address, 6)
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == before)

    relocatable_path = tmp_path / "relocatable.exe"
    original = _FIXTURE.read_bytes()
    relocatable_path.write_bytes(original)
    with Binary(relocatable_path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        before = binary.read_bytes(entry_address, 6)
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == before)


@pytest.mark.integration
def test_public_pass_rejects_referenced_thumb_cave_without_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / _FIXTURE.name
    _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        original = binary.read_bytes(entry_address, 6)
        real_cmdj = binary.r2.cmdj

        def xref_into_cave(command: str, *args: object, **kwargs: object) -> object:
            value = real_cmdj(command, *args, **kwargs)
            if command == "axlj" and isinstance(value, list):
                return [*value, {"to": _IMAGE_BASE + _CAVE_RVA}]
            return value

        monkeypatch.setattr(binary.r2, "cmdj", xref_into_cave)
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == original)


@pytest.mark.integration
def test_public_pass_rejects_xref_into_overwritten_nop_without_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / _FIXTURE.name
    _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        original = binary.read_bytes(entry_address, 6)
        real_cmdj = binary.r2.cmdj

        def xref_into_function(command: str, *args: object, **kwargs: object) -> object:
            value = real_cmdj(command, *args, **kwargs)
            if command == "axlj" and isinstance(value, list):
                return [*value, {"to": _IMAGE_BASE + _ENTRY_RVA + 2}]
            return value

        monkeypatch.setattr(binary.r2, "cmdj", xref_into_function)
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == original)


@pytest.mark.integration
def test_public_pass_rolls_back_cave_after_injected_trampoline_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / _FIXTURE.name
    _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        cave_address = _r2_address(binary, _CAVE_RVA)
        entry_original = binary.read_bytes(entry_address, 6)
        cave_original = binary.read_bytes(cave_address, _VM_STUB_SIZE)
        real_write = binary.write_bytes
        failed_once = False

        def fail_entry_once(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if address == entry_address and not failed_once:
                failed_once = True
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_once)
        result = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31}).apply(binary)
        expect(failed_once)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == entry_original)
        expect(binary.read_bytes(cave_address, _VM_STUB_SIZE) == cave_original)


@pytest.mark.integration
def test_public_pass_rolls_back_both_sites_after_corrupt_post_install_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / _FIXTURE.name
    original_image = _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        cave_address = _r2_address(binary, _CAVE_RVA)
        entry_original = binary.read_bytes(entry_address, 6)
        cave_original = binary.read_bytes(cave_address, _VM_STUB_SIZE)
        real_read = binary.read_bytes
        real_write = binary.write_bytes
        installed = False
        corrupted = False
        restore_entry_write_failed = False
        cave_restore_attempted = False

        def observe_install(address: int, data: bytes) -> bool:
            nonlocal installed, restore_entry_write_failed, cave_restore_attempted
            if address == entry_address and len(data) == _ENTRY_PATCH_SIZE:
                result = real_write(address, data)
                installed = result
                return result
            if address == entry_address and len(data) == _FUNCTION_SIZE and not restore_entry_write_failed:
                real_write(address, data)
                restore_entry_write_failed = True
                raise OSError("injected entry rollback reporting failure")
            if address == cave_address and data == cave_original:
                cave_restore_attempted = True
            return real_write(address, data)

        def corrupt_post_install_read(address: int, size: int) -> bytes:
            nonlocal corrupted
            value = real_read(address, size)
            if installed and not corrupted and address == entry_address and size == _FUNCTION_SIZE:
                corrupted = True
                return bytes([value[0] ^ 0x01]) + value[1:]
            return value

        monkeypatch.setattr(binary, "write_bytes", observe_install)
        monkeypatch.setattr(binary, "read_bytes", corrupt_post_install_read)
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        with pytest.raises(RuntimeError, match="rollback could not verify both sites"):
            mutation_pass.apply(binary)
        expect(corrupted and restore_entry_write_failed and cave_restore_attempted)
        expect(binary.read_bytes(entry_address, 6) == entry_original)
        expect(binary.read_bytes(cave_address, _VM_STUB_SIZE) == cave_original)
        binary.save()
        expect(path.read_bytes() == original_image)


@pytest.mark.integration
def test_public_pass_validator_rejection_restores_entry_and_cave(tmp_path: Path) -> None:
    source_path = tmp_path / "source.exe"
    original_image = _fixed_image_copy(source_path)
    session = MorphSession(tmp_path / "session")
    working_path = session.start(source_path)

    class RejectValidation:
        def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working_path, writable=True) as binary:
        entry_address = _r2_address(binary, _ENTRY_RVA)
        cave_address = _r2_address(binary, _CAVE_RVA)
        mutation_pass = CodeVirtualizationPass(config={"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=RejectValidation(),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(entry_address, 6) == original_image[512 : 512 + 6])
        expect(binary.read_bytes(cave_address, _VM_STUB_SIZE) == original_image[512 + 8 : 512 + 8 + _VM_STUB_SIZE])
        binary.save()
        expect(working_path.read_bytes() == original_image)


@pytest.mark.integration
def test_public_pass_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    path = tmp_path / _FIXTURE.name
    original_image = _fixed_image_copy(path)
    with Binary(path, writable=True) as binary:
        result = CodeVirtualizationPass(config={"probability": 0.0, "seed": 31}).apply(binary)
        expect(result["functions_virtualized"] == 0)
        binary.save()
    expect(path.read_bytes() == original_image)


@pytest.mark.integration
def test_public_pass_validator_exception_restores_entry_and_cave(tmp_path: Path) -> None:
    source_path = tmp_path / "source.exe"
    original_image = _fixed_image_copy(source_path)
    session = MorphSession(tmp_path / "session")
    working_path = session.start(source_path)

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
            mutation_pass.apply(binary)
        expect(not mutation_pass.get_records())
        binary.save()
    expect(working_path.read_bytes() == original_image)
