"""Bounded Unicorn evidence for the ELF32 ARM A32 CFF preview."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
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
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "control_flow_flattening_elf_arm32_a32.s"
_SECOND_FIXTURE_ASSEMBLY = """\
.syntax unified
.arm
.text
.globl cff_a32_second_fixture
.type cff_a32_second_fixture,%function
cff_a32_second_fixture:
    mov r2, r0
    cmp r2, #7
    beq 1f
    nop
    nop
    nop
    add r0, r0, #3
    b 2f
1:
    sub r0, r0, #5
2:
    bx lr
.size cff_a32_second_fixture, .-cff_a32_second_fixture
"""
_SECOND_NOP_RUN_OFFSET = 12
_SECOND_INPUT_VALUES = (0, 1, 6, 7, 8, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_NOP_RUN_OFFSET = 8
_NOP_RUN = bytes.fromhex("00f020e300f020e300f020e3")
_BRANCH_OVER_DEAD_CODE = bytes.fromhex("010000ea01c08ce201c08ce2")
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_STOP_ADDRESS = _CODE_BASE + 0xFFC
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


def _build_elf_arm32(tmp_path: Path, *, executable: bool = True) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF ARM32 A32 CFF evidence requires clang, ld.lld, and radare2")
    object_file = tmp_path / "cff_a32.o"
    binary = tmp_path / ("cff_a32" if executable else "cff_a32_object")
    run_command([clang, "--target=armv7-linux-gnueabihf", "-c", _SOURCE, "-o", object_file], check=True, text=True)
    if executable:
        run_command(
            [
                linker,
                "-m",
                "armelf_linux_eabi",
                "-z",
                "max-page-size=4096",
                "--image-base=0",
                "--entry=cff_a32_fixture",
                "-Ttext=0x2000",
                object_file,
                "-o",
                binary,
            ],
            check=True,
            text=True,
        )
    else:
        shutil.copyfile(object_file, binary)
    return binary


def _build_second_elf_arm32(tmp_path: Path) -> Path:
    """Build a separate A32 fixture with a different branch and arithmetic shape."""
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("independent ELF ARM32 A32 CFF fixture requires clang, ld.lld, and radare2")
    source = tmp_path / "cff_a32_second_fixture.s"
    object_file = tmp_path / "cff_a32_second_fixture.o"
    binary = tmp_path / "cff_a32_second_fixture"
    source.write_text(_SECOND_FIXTURE_ASSEMBLY, encoding="ascii")
    run_command(
        [clang, "--target=armv7-linux-gnueabihf", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "-z",
            "max-page-size=4096",
            "--image-base=0",
            "--entry=cff_a32_second_fixture",
            "-Ttext=0x2000",
            str(object_file),
            "-o",
            str(binary),
        ],
        check=True,
        text=True,
    )
    return binary


@contextmanager
def _open_binary(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd("af @ 0x2000")
        binary._functions_cache = None
        yield binary


def _emulate(code: bytes, entry_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_BASE + entry_offset, _STOP_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_preserves_emulated_state(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original_file = target.read_bytes()
    with _open_binary(target) as binary:
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size, text_file_start = int(text["vaddr"]), int(text["size"]), int(text["paddr"])
        code = binary.read_bytes(text_start, text_size)
        functions = binary.get_functions()
        function = next(function for function in functions if function.get("addr") == text_start)
        entry_offset = int(function["addr"]) - text_start
        input_values = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0x12345678, 0xFFFFFFFE, 0xFFFFFFFF)
        before = {
            (value, nzcv): _emulate(code, entry_offset, value, nzcv) for value in input_values for nzcv in range(16)
        }
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        mutated_text = binary.read_bytes(text_start, text_size)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        binary.save()

    after = {
        (value, nzcv): _emulate(mutated_text, entry_offset, value, nzcv) for value in input_values for nzcv in range(16)
    }
    changed = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before_byte != after_byte
    }
    expect(architecture.get("format") == "ELF32" and architecture.get("arch") == "arm", architecture)
    expect(code[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _NOP_RUN)
    expect(mutated_text[_NOP_RUN_OFFSET : _NOP_RUN_OFFSET + len(_NOP_RUN)] == _BRANCH_OVER_DEAD_CODE, result)
    expect(
        result["mutations_applied"] == result["jump_obfuscations"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["metadata"]["jump_obfuscations"] == 1
        and records[0]["metadata"]["opaque_predicates"] == 0
        and support.supports("ELF", "arm"),
        {"result": result, "records": records, "support": support},
    )
    expect(before == after, "A32 CFF preview changed registers, flags, stack, or return state")
    expect(changed == set(range(text_file_start + _NOP_RUN_OFFSET, text_file_start + _NOP_RUN_OFFSET + len(_NOP_RUN))))
    expect(len(original_file) == len(target.read_bytes()), "ELF file size changed")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_rejects_relocatable_object(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path, executable=False)
    before = target.read_bytes()
    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == before, "unsupported ET_REL input was modified")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 0.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained CFF records")
    expect(target.read_bytes() == original, "probability=0 changed the complete ELF32 image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    write_state: dict[str, Any] = {}

    with _open_binary(target) as binary:
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        nop_address = int(text["vaddr"]) + _NOP_RUN_OFFSET
        real_read = binary.read_bytes
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and address == nop_address and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                first_changed = next(
                    index
                    for index, (before_byte, after_byte) in enumerate(zip(original_bytes, data, strict=True))
                    if before_byte != after_byte
                )
                partial_length = first_changed + 1
                expect(partial_length < len(data), "A32 CFF mutation has no partial-write range")
                write_state.update(address=address, size=len(data), partial_length=partial_length)
                expect(real_write(address, data[:partial_length]), "could not inject partial A32 CFF write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size", 0) == len(_NOP_RUN), "A32 CFF did not reach the injected partial write")
    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained A32 CFF records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete ELF32 image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        def capture_structural_baseline(self, *_args: Any) -> dict[str, Any]:
            return {}

        def validate_mutation(self, _binary: Any, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "A32 CFF did not reach mutation validation")
    expect(
        result["mutations_applied"] == 0
        and result["functions_mutated"] == 0
        and result["validation_status"] == "rejected",
        result,
    )
    expect(not mutation_pass.get_records(), "validation rejection retained A32 CFF records")
    expect(target.read_bytes() == original, "validation rejection changed the complete ELF32 image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_elf_arm32(tmp_path)
    original = target.read_bytes()

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> None:
        raise OSError("injected validation failure")

    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 31}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(mutation_pass._validation_status == "failed", "validator exception status was not recorded")
    expect(not mutation_pass.get_records(), "validator exception retained A32 CFF records")
    expect(target.read_bytes() == original, "validator exception changed the complete ELF32 image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_second_fixture_preserves_emulated_state(tmp_path: Path) -> None:
    target = _build_second_elf_arm32(tmp_path)
    original_image = target.read_bytes()
    with _open_binary(target) as binary:
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size, text_file_start = int(text["vaddr"]), int(text["size"]), int(text["paddr"])
        code = binary.read_bytes(text_start, text_size)
        function = next(function for function in binary.get_functions() if function.get("addr") == text_start)
        entry_offset = int(function["addr"]) - text_start
        before = {
            (value, nzcv): _emulate(code, entry_offset, value, nzcv)
            for value in _SECOND_INPUT_VALUES
            for nzcv in range(16)
        }
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 20261214}
        )
        result = mutation_pass.apply(binary)
        mutated_text = binary.read_bytes(text_start, text_size)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    updated_image = target.read_bytes()
    after = {
        (value, nzcv): _emulate(mutated_text, entry_offset, value, nzcv)
        for value in _SECOND_INPUT_VALUES
        for nzcv in range(16)
    }
    changed = {
        offset for offset, (old, new) in enumerate(zip(original_image, updated_image, strict=True)) if old != new
    }
    expect(architecture.get("format") == "ELF32" and architecture.get("arch") == "arm", architecture)
    expect(code[_SECOND_NOP_RUN_OFFSET : _SECOND_NOP_RUN_OFFSET + len(_NOP_RUN)] == _NOP_RUN)
    expect(
        mutated_text[_SECOND_NOP_RUN_OFFSET : _SECOND_NOP_RUN_OFFSET + len(_NOP_RUN)] == _BRANCH_OVER_DEAD_CODE,
        result,
    )
    expect(
        result["mutations_applied"] == result["jump_obfuscations"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["metadata"]["jump_obfuscations"] == 1
        and records[0]["metadata"]["opaque_predicates"] == 0
        and mutation_pass.get_support().supports("ELF", "arm"),
        {"result": result, "records": records},
    )
    expect(before == after, "second A32 CFF fixture changed registers, flags, stack, or return state")
    expect(
        changed
        == set(
            range(
                text_file_start + _SECOND_NOP_RUN_OFFSET,
                text_file_start + _SECOND_NOP_RUN_OFFSET + len(_NOP_RUN),
            )
        ),
        changed,
    )
    expect(len(original_image) == len(updated_image), "second A32 CFF fixture changed ELF file size")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_second_fixture_probability_zero_is_full_image_noop(
    tmp_path: Path,
) -> None:
    target = _build_second_elf_arm32(tmp_path)
    original_image = target.read_bytes()
    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 0.0, "max_functions_to_flatten": 1, "seed": 20261214}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "second fixture probability=0 retained CFF records")
    expect(target.read_bytes() == original_image, "second fixture probability=0 changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_second_fixture_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_elf_arm32(tmp_path)
    original_image = target.read_bytes()
    write_state: dict[str, Any] = {}
    with _open_binary(target) as binary:
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        nop_address = int(text["vaddr"]) + _SECOND_NOP_RUN_OFFSET
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and address == nop_address and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                changed_index = next(
                    i for i, (old, new) in enumerate(zip(original_bytes, data, strict=True)) if old != new
                )
                partial_length = changed_index + 1
                expect(partial_length < len(data), "second fixture mutation has no partial-write range")
                write_state.update(address=address, size=len(data), partial_length=partial_length)
                expect(real_write(address, data[:partial_length]), "could not inject second fixture partial write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 20261214}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size") == len(_NOP_RUN), "second fixture did not reach the injected partial write")
    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "second fixture partial-write rollback retained CFF records")
    expect(target.read_bytes() == original_image, "second fixture partial-write rollback changed the full image")


@pytest.mark.integration
def test_elf_arm32_a32_control_flow_flattening_second_fixture_validation_rejection_restores_full_image(
    tmp_path: Path,
) -> None:
    target = _build_second_elf_arm32(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        def capture_structural_baseline(self, *_args: Any) -> dict[str, Any]:
            return {}

        def validate_mutation(self, _binary: Any, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with _open_binary(target) as binary:
        mutation_pass = ControlFlowFlatteningPass(
            {"min_blocks_required": 3, "probability": 1.0, "max_functions_to_flatten": 1, "seed": 20261214}
        )
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "second fixture did not reach mutation validation")
    expect(
        result["mutations_applied"] == 0
        and result["functions_mutated"] == 0
        and result["validation_status"] == "rejected",
        result,
    )
    expect(not mutation_pass.get_records(), "second fixture validation rejection retained CFF records")
    expect(target.read_bytes() == original_image, "second fixture validation rejection changed the full image")
