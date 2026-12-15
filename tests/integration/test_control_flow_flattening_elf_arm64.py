from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_FUNCTION_SOURCE = """.text
.global _start
.type _start,%function
_start:
    mov x0, #1
    bl transform
    b .
.size _start, .-_start
.global transform
.type transform,%function
transform:
    cmp x0, #0
    b.eq .Lzero
    add x0, x0, #1
    b .Lend
.Lzero:
    sub x0, x0, #1
.Lend:
    .rept 8
    nop
    .endr
    ret
.size transform, .-transform
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "cff_arm64.s"
    object_file = tmp_path / "cff_arm64.o"
    binary_path = tmp_path / "cff_arm64.elf"
    source.write_text(_FUNCTION_SOURCE, encoding="ascii")

    cross_compiler = shutil.which("aarch64-linux-gnu-gcc")
    if cross_compiler:
        run_command(
            [cross_compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
            check=True,
            text=True,
        )
        return binary_path

    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires a cross compiler or clang and ld.lld")
    run_command(
        [clang, "--target=aarch64-linux-gnu", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", str(object_file), "-o", str(binary_path)],
        check=True,
        text=True,
    )
    return binary_path


def _run_arm64_function(code: bytes, address: int, value: int) -> int:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
    emulator.emu_start(address, stop, count=256)
    expect(emulator.reg_read(UC_ARM64_REG_PC) == stop)
    return emulator.reg_read(UC_ARM64_REG_X0)


def test_arm64_cff_nop_sled_preserves_function_semantics(tmp_path: Path) -> None:
    binary_path = _build_arm64_elf(tmp_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        symbol = next(item for item in binary.r2.cmdj("isj") if item.get("name") == "transform")
        address, size = int(symbol["vaddr"]), int(symbol["size"])
        original = binary.read_bytes(address, size)
        before = [_run_arm64_function(original, address, value) for value in (0, 1)]

        result = ControlFlowFlatteningPass(
            {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1}
        ).apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, address, value) for value in (0, 1)]

    expect(result["jump_obfuscations"] > 0 and mutated != original)
    expect(after == before == [0xFFFFFFFFFFFFFFFF, 2])


@pytest.mark.integration
def test_elf_arm64_cff_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 0.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["jump_obfuscations"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero ELF AArch64 CFF retained mutation records")
    expect(target.read_bytes() == original, "probability-zero ELF AArch64 CFF changed the full image")


@pytest.mark.integration
def test_elf_arm64_cff_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_arm64_elf(tmp_path)
    original = target.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        symbol = next(item for item in binary.r2.cmdj("isj") if item.get("name") == "transform")
        function_start, function_end = int(symbol["vaddr"]), int(symbol["vaddr"]) + int(symbol["size"])
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            in_function = function_start <= address and address + len(data) <= function_end
            if not write_state and in_function and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                changed = next(
                    index
                    for index, (before, after) in enumerate(zip(original_bytes, data, strict=True))
                    if before != after
                )
                partial_length = changed + 1
                expect(partial_length < len(data), "ELF AArch64 CFF write has no partial-write range")
                write_state.update(address=address, size=len(data))
                expect(real_write(address, data[:partial_length]), "could not inject partial ELF AArch64 CFF write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size", 0) > 1, "ELF AArch64 CFF did not reach the injected partial write")
    expect(result["mutations_applied"] == 0 and result["jump_obfuscations"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF AArch64 CFF records")
    expect(target.read_bytes() == original, "partial-write rollback changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_cff_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original = target.read_bytes()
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
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1, "seed": 31}
        )
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "ELF AArch64 CFF did not reach mutation validation")
    expect(result["mutations_applied"] == 0 and result["validation_status"] == "rejected", result)
    expect(not mutation_pass.get_records(), "validation rejection retained ELF AArch64 CFF records")
    expect(target.read_bytes() == original, "validation rejection changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_cff_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_arm64_elf(tmp_path)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected ELF AArch64 CFF validation failure")

    mutation_pass = ControlFlowFlatteningPass(
        {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1, "seed": 31}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="injected ELF AArch64 CFF validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validations, "ELF AArch64 CFF validator was not called")
    expect(not mutation_pass.get_records(), "validation exception retained ELF AArch64 CFF records")
    expect(target.read_bytes() == original, "validation exception changed the full ELF AArch64 image")
