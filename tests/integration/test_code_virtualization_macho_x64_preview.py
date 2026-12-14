"""Bounded fixed-image Mach-O x86-64 CodeVirtualization proof."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.code_virtualization_inject import (
    is_macho_x64_fixed_image_preview_target,
    macho_x64_fixed_image_runtime_bias,
    predict_blob_vaddr,
)
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "code_virtualization_macho_x64"
_FIXTURE_SHA256 = "abc50a7d4d192ba86b255cd74f41147941d613582380869410b4d3f12d93d4c4"
_TARGET_RVA = 0x296
_TARGET_SPAN = 20
_CAVE_RVA = _TARGET_RVA + _TARGET_SPAN + 1
_STACK_BASE = 0x700000000000
_STACK_SIZE = 0x10000
_STACK_ENTRY_OFFSET = _STACK_SIZE // 2 + 8
_RETURN_SENTINEL = 0x710000000000
_EXPECTED_RETURN = 42
_TRAMPOLINE_WRITE_NUMBER = 2
_EXPECTED_WRITE_SITES = 4
_MACHO_LC_SEGMENT_64 = 0x19
_CALLEE_SAVED = ("RBX", "RBP", "R12", "R13", "R14", "R15")
_REGISTERS = {
    "RAX": "UC_X86_REG_RAX",
    "RBX": "UC_X86_REG_RBX",
    "RBP": "UC_X86_REG_RBP",
    "R12": "UC_X86_REG_R12",
    "R13": "UC_X86_REG_R13",
    "R14": "UC_X86_REG_R14",
    "R15": "UC_X86_REG_R15",
    "RSP": "UC_X86_REG_RSP",
}


def _text_segment(image: bytes) -> tuple[int, int, int, int]:
    expect(image[:4] == b"\xcf\xfa\xed\xfe")
    command_count, command_bytes = struct.unpack_from("<II", image, 16)
    cursor = 32
    commands_end = cursor + command_bytes
    for _ in range(command_count):
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command == _MACHO_LC_SEGMENT_64:
            name, vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<16sQQQQ", image, cursor + 8)
            if name.split(b"\0", 1)[0] == b"__TEXT":
                return vmaddr, vmsize, fileoff, filesize
        cursor += command_size
        expect(cursor <= commands_end)
    raise AssertionError("fixture has no __TEXT segment")


def _emulate_target(path: Path) -> dict[str, int]:
    unicorn = pytest.importorskip("unicorn")
    x86_const = pytest.importorskip("unicorn.x86_const")
    image = path.read_bytes()
    vmaddr, vmsize, fileoff, filesize = _text_segment(image)
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(vmaddr, (vmsize + 0xFFF) & ~0xFFF)
    uc.mem_write(vmaddr, image[fileoff : fileoff + filesize])
    uc.mem_map(_STACK_BASE, _STACK_SIZE)
    uc.mem_map(_RETURN_SENTINEL, 0x1000)
    rsp = _STACK_BASE + _STACK_ENTRY_OFFSET
    uc.mem_write(rsp, struct.pack("<Q", _RETURN_SENTINEL))
    uc.reg_write(x86_const.UC_X86_REG_RSP, rsp)
    for index, name in enumerate(_CALLEE_SAVED, start=1):
        uc.reg_write(getattr(x86_const, _REGISTERS[name]), 0x1111 * index)
    uc.emu_start(vmaddr - fileoff + _TARGET_RVA, _RETURN_SENTINEL, count=1_000_000)
    return {name: int(uc.reg_read(getattr(x86_const, register))) for name, register in _REGISTERS.items()} | {
        "return_slot": struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
    }


def _mutate(path: Path) -> dict[str, int]:
    with Binary(path, writable=True) as binary:
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        return result


def test_fixed_image_macho_x64_preview_preserves_abi_observables_and_limits_writes(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256)
    original = tmp_path / "original"
    mutated = tmp_path / "mutated"
    shutil.copyfile(_FIXTURE, original)
    shutil.copyfile(_FIXTURE, mutated)

    before = _emulate_target(original)
    stats = _mutate(mutated)
    after = _emulate_target(mutated)
    # RFLAGS is caller-saved; return value, callee-saved registers, and stack are the ABI observables.
    expect(before["RAX"] == after["RAX"] == _EXPECTED_RETURN)
    expect(before["RSP"] == after["RSP"] and before["return_slot"] == after["return_slot"])
    expect(before["RSP"] % 16 == after["RSP"] % 16 == 0)
    expect(all(before[register] == after[register] for register in _CALLEE_SAVED))
    expect(stats["functions_virtualized"] == 1 and stats["mutations_applied"] == 1)

    before_bytes, after_bytes = original.read_bytes(), mutated.read_bytes()
    expect(len(before_bytes) == len(after_bytes))
    changed = {
        index for index, (left, right) in enumerate(zip(before_bytes, after_bytes, strict=True)) if left != right
    }
    expect(changed)
    expect(
        all(
            _TARGET_RVA <= offset < _TARGET_RVA + _TARGET_SPAN
            or _CAVE_RVA <= offset < _CAVE_RVA + stats["total_bytecode_bytes"]
            for offset in changed
        )
    )


def test_preview_rejects_pie_image_without_mutation(tmp_path: Path) -> None:
    candidate = tmp_path / "pie"
    image = bytearray(_FIXTURE.read_bytes())
    flags = struct.unpack_from("<I", image, 24)[0]
    struct.pack_into("<I", image, 24, flags | 0x00200000)
    candidate.write_bytes(image)
    before = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        binary.analyze("aaa")
        expect(not is_macho_x64_fixed_image_preview_target(binary))
        result = CodeVirtualizationPass(config={"probability": 1.0}).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
    expect(candidate.read_bytes() == before)


def test_preview_normalizes_absolute_radare2_section_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    with Binary(_FIXTURE, writable=False) as binary:
        binary.analyze("aaa")
        original_cmdj = binary.r2.cmdj
        preferred_vmaddr, _vmsize, segment_fileoff, _filesize = _text_segment(_FIXTURE.read_bytes())
        preferred_base = preferred_vmaddr - segment_fileoff
        sections = original_cmdj("iSj")
        text_section = next(
            section
            for section in sections
            if isinstance(section, dict) and str(section.get("name", "")).endswith("__text")
        )
        relative_section_vaddr = int(text_section["paddr"]) - segment_fileoff
        preferred_section_vaddr = preferred_base + relative_section_vaddr

        def sections_with_vaddr(section_vaddr: int):
            def command_with_address_domain(command: str) -> object:
                result = original_cmdj(command)
                if command == "iSj" and isinstance(result, list):
                    for section in result:
                        if isinstance(section, dict) and str(section.get("name", "")).endswith("__text"):
                            section["vaddr"] = section_vaddr
                return result

            return command_with_address_domain

        # Exercise the file-relative form and the preferred-VA form explicitly,
        # independent of which form this host's radare2 build returns natively.
        for section_vaddr, expected_cave_vaddr, expected_runtime_bias in (
            (relative_section_vaddr, _CAVE_RVA, preferred_base),
            (preferred_section_vaddr, preferred_base + _CAVE_RVA, 0),
        ):
            with monkeypatch.context() as patch:
                patch.setattr(binary.r2, "cmdj", sections_with_vaddr(section_vaddr))
                expect(is_macho_x64_fixed_image_preview_target(binary))
                expect(predict_blob_vaddr(binary) == expected_cave_vaddr)
                expect(macho_x64_fixed_image_runtime_bias(binary) == expected_runtime_bias)


def test_preview_rejects_truncated_load_commands_without_mutation(tmp_path: Path) -> None:
    candidate = tmp_path / "truncated"
    image = bytearray(_FIXTURE.read_bytes())
    struct.pack_into("<I", image, 36, 0)
    candidate.write_bytes(image)
    before = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        binary.analyze("aaa")
        expect(not is_macho_x64_fixed_image_preview_target(binary))
        result = CodeVirtualizationPass(config={"probability": 1.0}).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
    expect(candidate.read_bytes() == before)


def test_preview_rejects_unwind_section_without_mutation(tmp_path: Path) -> None:
    candidate = tmp_path / "unwind"
    image = bytearray(_FIXTURE.read_bytes())
    _text_segment_offset = 32 + 72 + 72
    image[_text_segment_offset : _text_segment_offset + 16] = b"__eh_frame\0".ljust(16, b"\0")
    candidate.write_bytes(image)
    before = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        binary.analyze("aaa")
        expect(not is_macho_x64_fixed_image_preview_target(binary))
        result = CodeVirtualizationPass(config={"probability": 1.0}).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
    expect(candidate.read_bytes() == before)


def test_failed_trampoline_write_restores_both_macho_write_sites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "rollback"
    shutil.copyfile(_FIXTURE, candidate)
    before = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        original_write = binary.write_bytes
        write_count = 0

        def partial_entry_failure(address: int, data: bytes) -> bool:
            nonlocal write_count
            write_count += 1
            if write_count == _TRAMPOLINE_WRITE_NUMBER:
                expect(original_write(address, data[:1]))
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_failure)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
        expect(write_count >= _EXPECTED_WRITE_SITES)
    expect(candidate.read_bytes() == before)


@pytest.mark.integration
def test_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        result = CodeVirtualizationPass(
            config={"probability": 0.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
    expect(candidate.read_bytes() == original)


@pytest.mark.integration
@pytest.mark.parametrize("failure_mode", ["partial_write", "readback_mismatch"])
def test_failed_macho_cave_write_restores_full_image(
    failure_mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        binary.analyze("aaa")
        cave_address = predict_blob_vaddr(binary)
        expect(cave_address is not None)
        real_write = binary.write_bytes
        real_read = binary.read_bytes
        fault_injected = False
        readback_fault_injected = False

        def fail_cave_write(address: int, data: bytes) -> bool:
            nonlocal fault_injected
            if address == cave_address and data != real_read(address, len(data)) and not fault_injected:
                fault_injected = True
                if failure_mode == "partial_write":
                    expect(real_write(address, data[:1]))
                    return False
            return real_write(address, data)

        def fail_cave_readback(address: int, size: int) -> bytes:
            nonlocal readback_fault_injected
            if (
                failure_mode == "readback_mismatch"
                and fault_injected
                and address == cave_address
                and not readback_fault_injected
            ):
                readback_fault_injected = True
                return b"\xcc" * size
            return real_read(address, size)

        monkeypatch.setattr(binary, "write_bytes", fail_cave_write)
        monkeypatch.setattr(binary, "read_bytes", fail_cave_readback)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
        expect(fault_injected)
        if failure_mode == "readback_mismatch":
            expect(readback_fault_injected)

    expect(candidate.read_bytes() == original)


@pytest.mark.integration
def test_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    session = MorphSession(tmp_path / "session")
    working = session.start(_FIXTURE)
    original = working.read_bytes()

    class RejectValidation:
        def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        )
        mutation_pass.bind_runtime(
            validation_manager=RejectValidation(),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0 and result["mutations_applied"] == 0)
        expect(not mutation_pass.get_records())
    expect(working.read_bytes() == original)


@pytest.mark.integration
def test_validator_exception_restores_full_image(tmp_path: Path) -> None:
    session = MorphSession(tmp_path / "session")
    working = session.start(_FIXTURE)
    original = working.read_bytes()

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> None:
        raise OSError("injected validation failure")

    with Binary(working, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=fail_validation),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.run(binary)
        binary.save()
        expect(not mutation_pass.get_records())
    expect(working.read_bytes() == original)
