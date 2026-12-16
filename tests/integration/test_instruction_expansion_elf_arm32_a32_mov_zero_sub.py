"""QEMU/Linux evidence for the exact A32 MOV-zero to SUB-zero profile."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import instruction_expansion
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.integration.test_instruction_expansion_elf_arm32_a32_mov_zero_eor import (
    _build_fixture,
    _new_pass,
    _run_qemu,
    _state_matrix,
    _target_candidate,
)
from tests.utils.assertions import expect

_MOV_R2_ZERO = bytes.fromhex("00 20 a0 e3")
_SUB_R2_ZERO = bytes.fromhex("02 20 42 e0")


def _force_sub(monkeypatch: pytest.MonkeyPatch) -> None:
    def select_sub(candidates: list[list[tuple[str, ...]]]) -> list[tuple[str, ...]]:
        sub = next((candidate for candidate in candidates if candidate[0][0] == "sub"), None)
        if sub is None:
            raise AssertionError(f"SUB alternative missing from A32 MOV-zero candidates: {candidates!r}")
        return sub

    monkeypatch.setattr(instruction_expansion.random, "choice", select_sub)


def _apply(image: Path, mutation_pass: InstructionExpansionPass, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        candidate = _target_candidate(binary)
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        result = mutation_pass.apply(binary)
        binary.save()
    return result


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_sub_preserves_registers_and_all_nzcv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = _build_fixture(tmp_path)
    execution = _run_qemu(image)
    before = _state_matrix(image)
    _force_sub(monkeypatch)
    mutation_pass = _new_pass(1.0)

    result = _apply(image, mutation_pass, monkeypatch)

    expect(result.get("mutations_applied") == 1, f"A32 SUB alternative was not selected: {result!r}")
    record = mutation_pass.get_records()[0]
    expect(record.original_disasm == "mov r2, 0", record.to_dict())
    expect(record.mutated_disasm == "sub r2, r2, r2", record.to_dict())
    expect(record.original_bytes.lower() == _MOV_R2_ZERO.hex(), record.to_dict())
    expect(record.mutated_bytes.lower() == _SUB_R2_ZERO.hex(), record.to_dict())
    expect(_state_matrix(image) == before, "A32 SUB changed full register, NZCV, SP/LR, or stack state")
    expect(_run_qemu(image) == execution, "A32 SUB rewrite changed QEMU process behavior")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_sub_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    image = _build_fixture(tmp_path)
    original = image.read_bytes()
    execution = _run_qemu(image)
    mutation_pass = _new_pass(0.0)
    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0, f"probability=0 expanded A32 MOV-zero: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained A32 MOV-zero expansion records")
    expect(image.read_bytes() == original, "probability=0 changed the complete A32 ELF image")
    expect(_run_qemu(image) == execution, "probability=0 changed QEMU execution")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_sub_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = _build_fixture(tmp_path)
    original = image.read_bytes()
    execution = _run_qemu(image)
    states = _state_matrix(image)
    _force_sub(monkeypatch)
    mutation_pass = _new_pass(1.0)
    injected = False

    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        candidate = _target_candidate(binary)
        address = int(candidate["addr"])
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            nonlocal injected
            if location == address and not injected and data != binary.read_bytes(location, len(data)):
                expect(data == _SUB_R2_ZERO, f"unexpected replacement payload: {data.hex()}")
                injected = True
                expect(real_write(location, data[:2]), "could not inject partial A32 SUB write")
                return False
            return real_write(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "A32 SUB profile did not reach partial-write injection")
    expect(result.get("mutations_applied") == 0, f"partial A32 SUB write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial A32 SUB write retained mutation records")
    expect(image.read_bytes() == original, "partial A32 SUB write did not restore the full ELF image")
    expect(_state_matrix(image) == states, "partial A32 SUB rollback changed architectural state")
    expect(_run_qemu(image) == execution, "partial A32 SUB rollback changed QEMU execution")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_sub_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_path = _build_fixture(tmp_path)
    original = original_path.read_bytes()
    execution = _run_qemu(original_path)
    states = _state_matrix(original_path)
    session = MorphSession(tmp_path / "elf-arm32-a32-mov-zero-sub-validator-rollback")
    image = session.start(original_path)
    validations: list[dict[str, Any]] = []
    _force_sub(monkeypatch)
    mutation_pass = _new_pass(1.0)
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    result = _apply(image, mutation_pass, monkeypatch)

    expect(result.get("mutations_applied") == 0, f"validator-rejected A32 SUB was counted: {result!r}")
    expect(len(validations) == 1, f"A32 SUB did not reach validation once: {validations!r}")
    expect(validations[0].get("mutated_disasm") == "sub r2, r2, r2", validations)
    expect(not mutation_pass.get_records(), "validator rejection retained A32 SUB mutation records")
    expect(image.read_bytes() == original, "validator rejection changed the full A32 ELF image")
    expect(_state_matrix(image) == states, "validator rejection changed A32 architectural state")
    expect(_run_qemu(image) == execution, "validator rejection changed QEMU execution")
    expect(session.cleanup(), "A32 SUB validator session cleanup failed")
