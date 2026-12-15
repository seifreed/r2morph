"""Independent second-fixture evidence for ELF ARM32/A32 expansion."""

from __future__ import annotations

import shutil
import struct
from collections.abc import Iterator
from contextlib import contextmanager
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
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SECOND_FIXTURE_ASSEMBLY = """\
.syntax unified
.arm
.text
.globl elf_arm32_a32_expansion_second_fixture
.type elf_arm32_a32_expansion_second_fixture,%function
elf_arm32_a32_expansion_second_fixture:
    mov r2, #0
    eor r0, r0, r2
    mov r3, r0
    add r1, r1, #2
    bx lr
.size elf_arm32_a32_expansion_second_fixture, .-elf_arm32_a32_expansion_second_fixture
"""
_INPUTS = (0, 1, 0x12345678, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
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
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STOP_ADDRESS = _CODE_BASE + 0xFFC
_PAGE_SIZE = 0x1000
_TEXT_VIRTUAL_ADDRESS = 0x2000
_CANDIDATE_SIZE = 4
_ET_EXEC = 2
_PT_DYNAMIC = 2
_PT_INTERP = 3


def _build_second_fixture(tmp_path: Path) -> Path:
    """Generate a static ET_EXEC with one distinct MOV-zero expansion candidate."""
    clang, linker, radare2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or radare2 is None:
        pytest.skip("independent ELF ARM32/A32 fixture requires clang, ld.lld, and radare2")
    source = tmp_path / "elf_arm32_a32_expansion_second_fixture.s"
    object_file = tmp_path / "elf_arm32_a32_expansion_second_fixture.o"
    image = tmp_path / "elf_arm32_a32_expansion_second_fixture"
    source.write_text(_SECOND_FIXTURE_ASSEMBLY, encoding="ascii")
    run_command(
        [clang, "--target=armv7-linux-gnueabihf", "-marm", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "--image-base=0",
            "--entry=elf_arm32_a32_expansion_second_fixture",
            "-Ttext=0x2000",
            str(object_file),
            "-o",
            str(image),
        ],
        check=True,
        text=True,
    )
    return image


@contextmanager
def _open_binary(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {_TEXT_VIRTUAL_ADDRESS:#x}")
        binary._functions_cache = None
        yield binary


def _function(binary: Binary) -> dict[str, Any]:
    function = next(function for function in binary.get_functions() if function.get("addr") == _TEXT_VIRTUAL_ADDRESS)
    return function


def _file_offset_for_virtual_range(image: bytes, address: int, size: int) -> int:
    program_header_offset = struct.unpack_from("<I", image, 28)[0]
    program_header_size, program_header_count = struct.unpack_from("<HH", image, 42)
    for index in range(program_header_count):
        entry = program_header_offset + index * program_header_size
        segment_type, file_offset, virtual_address = struct.unpack_from("<III", image, entry)
        file_size = struct.unpack_from("<I", image, entry + 16)[0]
        if segment_type == 1 and virtual_address <= address and address + size <= virtual_address + file_size:
            return file_offset + address - virtual_address
    raise AssertionError(f"virtual range [0x{address:x}, 0x{address + size:x}) is not file-backed")


def _emulate(code: bytes, entry_offset: int, r0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, _PAGE_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_BASE + entry_offset, _STOP_ADDRESS, count=32)
    return (
        *(emulator.reg_read(register) for register in _REGISTERS),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _new_pass(probability: float) -> InstructionExpansionPass:
    return InstructionExpansionPass({"max_expansions_per_function": 1, "probability": probability, "seed": 20261214})


def test_elf_arm32_a32_instruction_expansion_mov_register_to_orr_preserves_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_fixture(tmp_path)
    monkeypatch.setattr(
        "r2morph.mutations.instruction_expansion.random.choice",
        lambda candidates: next(candidate for candidate in candidates if candidate[0][0] == "orr"),
    )
    with _open_binary(target) as binary:
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_code = binary.read_bytes(address, size)
        mutation_pass = _new_pass(1.0)
        instructions = mutation_pass._get_instructions(binary, function)
        candidate = next(instruction for instruction in instructions if instruction.get("disasm") == "mov r3, r0")
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        before = {(r0, nzcv): _emulate(original_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
        result = mutation_pass.apply(binary)
        updated_code = binary.read_bytes(address, size)
        records = mutation_pass.get_records()
        binary.save()

    after = {(r0, nzcv): _emulate(updated_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0].original_disasm == "mov r3, r0", records[0].to_dict())
    expect(records[0].mutated_disasm == "orr r3, r0, r0", records[0].to_dict())
    expect(before == after, "ORR expansion changed full register, NZCV, stack, or return state")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_second_fixture_preserves_state(tmp_path: Path) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    with _open_binary(target) as binary:
        architecture = binary.get_arch_info()
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_code = binary.read_bytes(address, size)
        candidate_file_offset = _file_offset_for_virtual_range(original_image, address, _CANDIDATE_SIZE)
        before = {(r0, nzcv): _emulate(original_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        updated_code = binary.read_bytes(address, size)
        records = mutation_pass.get_records()
        binary.save()

    updated_image = target.read_bytes()
    after = {(r0, nzcv): _emulate(updated_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
    changed = {index for index, (old, new) in enumerate(zip(original_image, updated_image, strict=True)) if old != new}
    expect(architecture == {"arch": "arm", "bits": 32, "endian": "little", "format": "ELF32", "machine": "ARM"})
    expect(struct.unpack_from("<H", original_image, 16)[0] == _ET_EXEC, "second fixture is not ELF ET_EXEC")
    program_header_offset = struct.unpack_from("<I", original_image, 28)[0]
    program_header_size, program_header_count = struct.unpack_from("<HH", original_image, 42)
    program_types = {
        struct.unpack_from("<I", original_image, program_header_offset + index * program_header_size)[0]
        for index in range(program_header_count)
    }
    expect(not program_types.intersection({_PT_DYNAMIC, _PT_INTERP}), "second fixture is dynamically linked")
    expect(
        original_code[:_CANDIDATE_SIZE] == bytes.fromhex("0020a0e3"),
        f"unexpected second-fixture candidate: {original_code.hex()}",
    )
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0].original_bytes == original_code[:_CANDIDATE_SIZE].hex(), records[0].to_dict())
    expect(records[0].mutated_bytes != records[0].original_bytes, records[0].to_dict())
    expect(
        records[0].original_disasm == "mov r2, 0"
        and records[0].mutated_disasm in {"eor r2, r2, r2", "sub r2, r2, r2", "bic r2, r2, r2"},
        records[0].to_dict(),
    )
    expect(before == after, "second A32 expansion fixture changed registers, flags, stack, or return state")
    changed_candidate = set(
        candidate_file_offset + index
        for index, (old, new) in enumerate(
            zip(original_code[:_CANDIDATE_SIZE], updated_code[:_CANDIDATE_SIZE], strict=True)
        )
        if old != new
    )
    expect(changed == changed_candidate, f"second A32 expansion changed unexpected file offsets: {changed}")
    expect(len(original_image) == len(updated_image), "second A32 expansion changed ELF image size")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_second_fixture_probability_zero_is_full_image_noop(
    tmp_path: Path,
) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    mutation_pass = _new_pass(0.0)
    with _open_binary(target) as binary:
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero second fixture retained expansion records")
    expect(target.read_bytes() == original_image, "probability-zero second fixture changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_second_fixture_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    write_state: dict[str, int] = {}
    with _open_binary(target) as binary:
        function = _function(binary)
        address = int(function["addr"])
        candidate = binary.get_function_disasm(address)[0]
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            if not write_state and location == address and real_read(location, len(data)) != data:
                original_bytes = real_read(location, len(data))
                changed_index = next(
                    i for i, (old, new) in enumerate(zip(original_bytes, data, strict=True)) if old != new
                )
                partial_length = changed_index + 1
                expect(partial_length < len(data), "second expansion candidate has no partial-write range")
                write_state.update(address=location, size=len(data), partial_length=partial_length)
                expect(real_write(location, data[:partial_length]), "could not inject second-fixture partial write")
                return False
            return real_write(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass(1.0)
        monkeypatch.setattr(
            mutation_pass,
            "_get_instructions",
            lambda _binary, _function: [candidate],
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        write_state.get("size") == _CANDIDATE_SIZE,
        "second expansion fixture did not reach injected partial write",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete second ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_second_fixture_validation_rejection_restores_full_image(
    tmp_path: Path,
) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        def capture_structural_baseline(self, *_args: Any) -> dict[str, Any]:
            return {}

        def validate_mutation(self, _binary: Any, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with _open_binary(target) as binary:
        mutation_pass = _new_pass(1.0)
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "second expansion fixture did not reach mutation validation")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained second-fixture expansion records")
    expect(target.read_bytes() == original_image, "validation rejection changed the complete second ELF image")
