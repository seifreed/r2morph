"""Bounded ELF ARM32/A32 evidence for LSL-by-one to ADD-same-register expansion."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import instruction_expansion
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.integration.test_instruction_expansion_elf_arm32_a32_second_fixture import (
    _INPUTS,
    _emulate,
    _function,
    _open_binary,
)
from tests.utils.assertions import expect
from tests.utils.process import run_command

_A32_INSTRUCTION_WIDTH = 4
_LSL_FIXTURE_ASSEMBLY = """\
.syntax unified
.arm
.text
.globl elf_arm32_a32_expansion_second_fixture
.type elf_arm32_a32_expansion_second_fixture,%function
elf_arm32_a32_expansion_second_fixture:
    mov r2, r0
    lsl r2, r2, #1
    mov r0, r2
    mov r4, r4
    mov r5, r5
    bx lr
.size elf_arm32_a32_expansion_second_fixture, .-elf_arm32_a32_expansion_second_fixture
"""


def _build_lsl_fixture(tmp_path: Path) -> Path:
    clang, linker, radare2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or radare2 is None:
        pytest.skip("ELF ARM32/A32 LSL expansion fixture requires clang, ld.lld, and radare2")
    source = tmp_path / "elf_arm32_a32_lsl_expansion.s"
    object_file = tmp_path / "elf_arm32_a32_lsl_expansion.o"
    image = tmp_path / "elf_arm32_a32_lsl_expansion"
    source.write_text(_LSL_FIXTURE_ASSEMBLY, encoding="ascii")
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


def _force_add(monkeypatch: pytest.MonkeyPatch) -> None:
    def select_add(candidates: list[list[tuple[str, ...]]]) -> list[tuple[str, ...]]:
        add = next((candidate for candidate in candidates if candidate[0][0] == "add"), None)
        if add is None:
            raise AssertionError(f"ADD candidate was missing from {candidates!r}")
        return add

    monkeypatch.setattr(instruction_expansion.random, "choice", select_add)


def _new_pass(probability: float) -> InstructionExpansionPass:
    return InstructionExpansionPass({"max_expansions_per_function": 1, "probability": probability, "seed": 20261216})


def _restrict_to_lsl(binary: Binary, mutation_pass: InstructionExpansionPass, monkeypatch: pytest.MonkeyPatch) -> None:
    function = _function(binary)
    candidate = next(
        instruction
        for instruction in mutation_pass._get_instructions(binary, function)
        if str(instruction.get("disasm", "")).lower() == "lsl r2, r2, 1"
    )
    monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])


def _state_matrix(code: bytes) -> dict[tuple[int, int], tuple[Any, ...]]:
    return {(value, nzcv): _emulate(code, 0, value, nzcv) for value in _INPUTS for nzcv in range(16)}


@pytest.mark.integration
def test_elf_arm32_a32_lsl_by_one_to_add_same_register_preserves_state_and_nzcv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_lsl_fixture(tmp_path)
    _force_add(monkeypatch)
    with _open_binary(target) as binary:
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_code = binary.read_bytes(address, size)
        before = _state_matrix(original_code)
        mutation_pass = _new_pass(1.0)
        _restrict_to_lsl(binary, mutation_pass, monkeypatch)
        result = mutation_pass.apply(binary)
        updated_code = binary.read_bytes(address, size)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0].original_disasm == "lsl r2, r2, 1", records[0].to_dict())
    expect(records[0].mutated_disasm == "add r2, r2, r2", records[0].to_dict())
    expect(before == _state_matrix(updated_code), "A32 LSL expansion changed registers, NZCV, stack, or return state")


@pytest.mark.integration
def test_elf_arm32_a32_lsl_expansion_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_lsl_fixture(tmp_path)
    original_image = target.read_bytes()
    mutation_pass = _new_pass(0.0)
    with _open_binary(target) as binary:
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "zero-probability LSL expansion changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_lsl_expansion_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_lsl_fixture(tmp_path)
    original_image = target.read_bytes()
    _force_add(monkeypatch)
    write_state: dict[str, int] = {}
    with _open_binary(target) as binary:
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_state = _state_matrix(binary.read_bytes(address, size))
        mutation_pass = _new_pass(1.0)
        instructions = mutation_pass._get_instructions(binary, function)
        candidate = next(
            instruction for instruction in instructions if str(instruction.get("disasm", "")).lower() == "lsl r2, r2, 1"
        )
        candidate_address = int(candidate["addr"])
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            if not write_state and location == candidate_address and real_read(location, len(data)) != data:
                original = real_read(location, len(data))
                changed_index = next(i for i, (old, new) in enumerate(zip(original, data, strict=True)) if old != new)
                partial_length = changed_index + 1
                expect(partial_length < len(data), "LSL-to-ADD encoding has no partial-write range")
                write_state.update(address=location, size=len(data), partial_length=partial_length)
                expect(real_write(location, data[:partial_length]), "could not inject partial A32 LSL write")
                return False
            return real_write(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        _restrict_to_lsl(binary, mutation_pass, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
        restored_code = binary.read_bytes(address, size)

    expect(
        write_state.get("size") == _A32_INSTRUCTION_WIDTH,
        "A32 LSL profile did not reach partial-write handling",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial A32 LSL write changed the complete ELF image")
    expect(original_state == _state_matrix(restored_code), "partial A32 LSL rollback changed architectural state")


@pytest.mark.integration
def test_elf_arm32_a32_lsl_expansion_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_lsl_fixture(tmp_path)
    original_image = target.read_bytes()
    _force_add(monkeypatch)
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        def capture_structural_baseline(self, *_args: Any) -> dict[str, Any]:
            return {}

        def validate_mutation(self, _binary: Any, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with _open_binary(target) as binary:
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_code = binary.read_bytes(address, size)
        original_state = _state_matrix(original_code)
        mutation_pass = _new_pass(1.0)
        _restrict_to_lsl(binary, mutation_pass, monkeypatch)
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()
        restored_code = binary.read_bytes(address, size)

    expect(validations and validations[0]["mutated_disasm"] == "add r2, r2, r2", validations)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "validation rejection changed the complete A32 LSL ELF image")
    expect(original_state == _state_matrix(restored_code), "validation rejection changed A32 LSL architectural state")
