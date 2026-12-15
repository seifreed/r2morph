"""Bounded emulated evidence for static ELF32 ARM A32 opaque predicates."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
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
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "opaque_predicates_elf_arm32_a32.s"
_CODE = 0x100000
_STACK = 0x200000
_STOP = _CODE + 0xFFC
_ENTRY = 0x2000
_ELF32_BITS = 32
_PT_GNU_STACK = 0x6474E551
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
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)


def _target(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF ARM32 A32 opaque-predicate evidence requires clang, ld.lld, and radare2")
    obj = tmp_path / "opaque_a32.o"
    target = tmp_path / "opaque_a32.elf"
    run_command([clang, "--target=armv7-linux-gnueabihf", "-c", _SOURCE, "-o", obj], check=True, text=True)
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "-z",
            "max-page-size=4096",
            "--image-base=0",
            "--entry=opaque_a32_fixture",
            "-Ttext=0x2000",
            "-static",
            obj,
            "-o",
            target,
        ],
        check=True,
        text=True,
    )
    return target


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if section["name"] == ".text")
    binary.r2.cmd(f"af @ {int(text['vaddr'])}")
    binary._functions_cache = None


def _emulate(code: bytes, entry_offset: int, r0: int, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE, 0x1000)
    emulator.mem_write(_CODE, code)
    emulator.mem_map(_STACK, 0x1000)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.emu_start(_CODE + entry_offset, _STOP, count=64)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_elf_arm32_a32_opaque_predicate_preserves_full_emulated_state(tmp_path: Path) -> None:
    target = _target(tmp_path)
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        info = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        function = next(fn for fn in binary.get_functions() if int(fn["addr"]) == int(text["vaddr"]))
        before_code = binary.read_bytes(function["addr"], function["size"])
        before = {
            (r0, flags): _emulate(before_code, 0, r0, flags)
            for r0 in (0, 1, 0x12345678, 0xFFFFFFFF)
            for flags in (value << 28 for value in range(16))
        }
        mutation = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12})
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        after_code = binary.read_bytes(function["addr"], function["size"])
        binary.save()
    after = {
        (r0, flags): _emulate(after_code, 0, r0, flags)
        for r0 in (0, 1, 0x12345678, 0xFFFFFFFF)
        for flags in (value << 28 for value in range(16))
    }
    expect(
        info["format"] == "ELF32"
        and info["arch"] == "arm"
        and info["bits"] == _ELF32_BITS
        and info["machine"] == "ARM"
        and info["endian"] == "little",
        info,
    )
    expect(
        result == {"mutations_applied": 1, "functions_mutated": 1}
        and len(records) == 1
        and records[0]["metadata"]["architecture_mode"] == "A32"
        and records[0]["mutated_bytes"] == "0100000a0000001a0cc0a0e1"
        and before == after
        and int(text["vaddr"]) <= int(function["addr"]) < int(text["vaddr"]) + int(text["size"]),
        {"result": result, "records": records, "states_equal": before == after},
    )


@pytest.mark.integration
def test_elf_arm32_a32_opaque_predicate_rejects_non_nop_and_rolls_back_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _target(tmp_path)
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        function = next(fn for fn in binary.get_functions() if int(fn["addr"]) == _ENTRY)
        address = int(function["addr"])
        expect(binary.write_bytes(address, bytes.fromhex("0000a0e1")))
        binary.save()
    unsupported = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12}).apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and target.read_bytes() == unsupported)

    target = _target(tmp_path / "partial")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        address = int(next(fn for fn in binary.get_functions() if int(fn["addr"]) == _ENTRY)["addr"])
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_write(write_address: int, data: bytes) -> bool:
            nonlocal failed_once
            if write_address == address and not failed_once:
                failed_once = True
                expect(write_bytes(write_address, data[:4]))
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12}).apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and target.read_bytes() == original)


@pytest.mark.integration
def test_elf_arm32_a32_opaque_predicate_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _target(tmp_path)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 12})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero opaque predicates changed the full ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_opaque_predicate_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _target(tmp_path)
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

    mutation = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12})
    mutation.bind_runtime(validation_manager=RejectValidation())
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = mutation.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the ELF ARM32 opaque-predicate mutation")
    expect(result["mutations_applied"] == 0 and not mutation.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the full ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_opaque_predicate_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = _target(tmp_path)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class FailValidation:
        @staticmethod
        def capture_structural_baseline(*_args: Any) -> dict[str, Any]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            raise RuntimeError("injected ELF ARM32 opaque-predicate validation failure")

    mutation = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12})
    mutation.bind_runtime(validation_manager=FailValidation())
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        with pytest.raises(RuntimeError, match="injected ELF ARM32 opaque-predicate validation failure"):
            mutation.apply(binary)
        binary.save()

    expect(validations, "validator was not called for the ELF ARM32 opaque-predicate mutation")
    expect(not mutation.get_records(), "validator exception retained ELF ARM32 opaque-predicate records")
    expect(target.read_bytes() == original, "validator exception changed the full ELF image")


@pytest.mark.integration
@pytest.mark.parametrize("unsupported_metadata", ("et_dyn", "pt_dynamic", "relocation"))
def test_elf_arm32_a32_opaque_predicate_rejects_loader_metadata(unsupported_metadata: str, tmp_path: Path) -> None:
    target = _target(tmp_path)
    image = bytearray(target.read_bytes())
    if unsupported_metadata == "et_dyn":
        image[16:18] = (3).to_bytes(2, "little")
    elif unsupported_metadata == "pt_dynamic":
        phoff = struct.unpack_from("<I", image, 28)[0]
        entry_size, count = struct.unpack_from("<HH", image, 42)
        stack_header = next(
            phoff + index * entry_size
            for index in range(count)
            if struct.unpack_from("<I", image, phoff + index * entry_size)[0] == _PT_GNU_STACK
        )
        struct.pack_into("<I", image, stack_header, 2)
    else:
        shoff = struct.unpack_from("<I", image, 32)[0]
        entry_size, count = struct.unpack_from("<HH", image, 46)
        section_header = next(
            shoff + index * entry_size
            for index in range(1, count)
            if struct.unpack_from("<I", image, shoff + index * entry_size + 4)[0] == 1
        )
        struct.pack_into("<I", image, section_header + 4, 9)
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 12}).apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and target.read_bytes() == before, unsupported_metadata)
