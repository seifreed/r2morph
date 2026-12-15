"""Bounded ELF AArch64 evidence for direct x0 ADRP/ADD/BL stack strings."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X8

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import EncodingScheme, StackStringsPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_STACK_BASE = 0x70000000
_EXIT_SYSCALL = 93
_AARCH64_BITS = 64

_SOURCE = r""".section .text,"ax"
.global _start
.type _start,%function
_start:
    bl transform
    mov x8, #93
    svc #0
.size _start, .-_start

.global transform
.type transform,%function
transform:
    stp x29, x30, [sp, #-16]!
    adrp x0, message
    add x0, x0, :lo12:message
    bl checksum
    ldp x29, x30, [sp], #16
    ret
.size transform, .-transform

.global checksum
.type checksum,%function
checksum:
    mov x1, x0
    mov w0, #0
.Lloop:
    ldrb w2, [x1], #1
    cbz w2, .Ldone
    add w0, w0, w2
    b .Lloop
.Ldone:
    ret
.size checksum, .-checksum

.p2align 4
.space 2048, 0

.section .rodata,"a"
message:
.asciz "stack-string-aarch64"
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "stack_strings_arm64.s"
    object_file = tmp_path / "stack_strings_arm64.o"
    binary = tmp_path / "stack_strings_arm64.elf"
    source.write_text(_SOURCE, encoding="ascii")
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires clang and ld.lld")
    run_command([clang, "--target=aarch64-linux-gnu", "-c", source, "-o", object_file], check=True, text=True)
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", object_file, "-o", binary],
        check=True,
        text=True,
    )
    return binary


def _run_exit_code(binary: Path) -> int:
    raw = binary.read_bytes()
    entry = struct.unpack_from("<Q", raw, 24)[0]
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 54)
    segments = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        segment_type, flags = struct.unpack_from("<II", raw, offset)
        if segment_type != 1:
            continue
        file_offset, vaddr, _paddr, file_size, mem_size = struct.unpack_from("<QQQQQ", raw, offset + 8)
        segments.append((file_offset, vaddr, file_size, mem_size, flags))
    first = min(address & ~(_PAGE_SIZE - 1) for _, address, _, _, _ in segments)
    last = max((address + size + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1) for _, address, _, size, _ in segments)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(first, last - first, UC_PROT_ALL)
    for file_offset, address, file_size, memory_size, _flags in segments:
        emulator.mem_write(address, raw[file_offset : file_offset + file_size])
        if memory_size > file_size:
            emulator.mem_write(address + file_size, bytes(memory_size - file_size))
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    exit_codes: list[int] = []

    def stop_on_exit(uc: Uc, address: int, size: int, _data: object) -> None:
        if uc.mem_read(address, size) == b"\x01\x00\x00\xd4" and uc.reg_read(UC_ARM64_REG_X8) == _EXIT_SYSCALL:
            exit_codes.append(uc.reg_read(UC_ARM64_REG_X0) & 0xFF)
            uc.emu_stop()

    emulator.hook_add(UC_HOOK_CODE, stop_on_exit)
    emulator.emu_start(entry, _STACK_BASE + 0x10000, count=10000)
    expect(
        len(exit_codes) == 1,
        f"exit_codes={exit_codes}, pc=0x{emulator.reg_read(UC_ARM64_REG_PC):x}, "
        f"x0={emulator.reg_read(UC_ARM64_REG_X0)}, x8={emulator.reg_read(UC_ARM64_REG_X8)}",
    )
    return exit_codes[0]


@pytest.mark.integration
@pytest.mark.parametrize("encoding", [EncodingScheme.XOR_SINGLE, EncodingScheme.ADD_SHIFT])
def test_elf_arm64_stack_strings_preserves_exit_code_and_hides_string(tmp_path: Path, encoding: str) -> None:
    original = _build_arm64_elf(tmp_path)
    protected = tmp_path / "stack_strings_arm64_mutated.elf"
    shutil.copy2(original, protected)
    before_bytes = original.read_bytes()
    expected_exit = _run_exit_code(original)

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        expect(binary.get_arch_info().get("bits") == _AARCH64_BITS)
        stack_pass = StackStringsPass({"probability": 1.0, "seed": 4, "encoding": encoding, "interleave_junk": False})
        result = stack_pass.apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    changed = {
        index for index, (left, right) in enumerate(zip(before_bytes, after_bytes, strict=False)) if left != right
    }
    expect(result["strings_transformed"] == 1 and changed, f"result={result}")
    expect(b"stack-string-aarch64\x00" not in after_bytes)
    expect(_run_exit_code(protected) == expected_exit)


@pytest.mark.integration
@pytest.mark.parametrize("encoding", [EncodingScheme.PLAIN, EncodingScheme.XOR_ROLLING])
def test_elf_arm64_stack_strings_rejects_unencoded_modes_without_writes(tmp_path: Path, encoding: str) -> None:
    original = _build_arm64_elf(tmp_path)
    original_bytes = original.read_bytes()
    with Binary(original, writable=True) as binary:
        binary.analyze("aaa")
        unsupported = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": encoding, "interleave_junk": False}
        ).apply(binary)
    expect(unsupported["strings_transformed"] == 0 and original.read_bytes() == original_bytes)


@pytest.mark.integration
def test_elf_arm64_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original_bytes = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        stack_pass = StackStringsPass(
            {"probability": 0.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = stack_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0 and not stack_pass.get_records(), result)
    expect(target.read_bytes() == original_bytes, "probability-zero ELF AArch64 StackStrings changed the full image")


@pytest.mark.integration
def test_elf_arm64_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_arm64_elf(tmp_path)
    original_bytes = target.read_bytes()
    write_state: dict[str, Any] = {"successful_mutations": 0}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            changed = real_read(address, len(data)) != data
            if changed and not write_state.get("failed"):
                if write_state["successful_mutations"] > 0 and len(data) > 1:
                    write_state["failed"] = True
                    write_state["failed_size"] = len(data)
                    expect(real_write(address, data[:1]), "could not inject partial AArch64 stack-string write")
                    return False
                write_state["successful_mutations"] += 1
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        stack_pass = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = stack_pass.apply(binary)
        binary.save()

    expect(write_state.get("failed_size", 0) > 1, f"StackStrings did not reach injected partial write: {write_state}")
    expect(result["strings_transformed"] == 0 and not stack_pass.get_records(), result)
    expect(target.read_bytes() == original_bytes, "partial-write rollback changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original_bytes = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(*_args: Any) -> dict[str, Any]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        stack_pass = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        stack_pass.bind_runtime(validation_manager=RejectValidation())
        result = stack_pass.apply(binary)
        binary.save()

    expect(validations, "ELF AArch64 StackStrings did not reach mutation validation")
    expect(result["strings_transformed"] == 0 and not stack_pass.get_records(), result)
    expect(target.read_bytes() == original_bytes, "validation rejection changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_stack_strings_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original_bytes = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected ELF AArch64 StackStrings validation failure")

    stack_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    stack_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = stack_pass.apply(binary)
        binary.save()

    expect(validations and result["strings_transformed"] == 0, {"validations": validations, "result": result})
    expect(not stack_pass.get_records(), "validation exception retained ELF AArch64 StackStrings records")
    expect(target.read_bytes() == original_bytes, "validation exception changed the full ELF AArch64 image")
