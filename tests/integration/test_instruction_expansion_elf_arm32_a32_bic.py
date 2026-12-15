"""Bounded ELF ARM32/A32 evidence for MOV-zero to BIC expansion."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from r2morph.mutations import instruction_expansion
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.integration.test_instruction_expansion_elf_arm32_a32_second_fixture import (
    _INPUTS,
    _build_second_fixture,
    _emulate,
    _function,
    _new_pass,
    _open_binary,
)
from tests.utils.assertions import expect

_A32_INSTRUCTION_WIDTH = 4


def _choose_bic(monkeypatch: pytest.MonkeyPatch) -> None:
    def select_bic(candidates: list[list[tuple[str, ...]]]) -> list[tuple[str, ...]]:
        bic = next((candidate for candidate in candidates if candidate[0][0] == "bic"), None)
        if bic is None:
            raise AssertionError(f"BIC candidate was missing from {candidates!r}")
        return bic

    monkeypatch.setattr(instruction_expansion.random, "choice", select_bic)


def _restrict_to_mov_zero(
    binary: Any,
    mutation_pass: InstructionExpansionPass,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    function = _function(binary)
    candidate = next(
        instruction
        for instruction in mutation_pass._get_instructions(binary, function)
        if str(instruction.get("disasm", "")).lower().startswith("mov r2,")
    )
    monkeypatch.setattr(mutation_pass, "_get_instructions", lambda _binary, _function: [candidate])


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_bic_matches_all_register_and_nzcv_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_fixture(tmp_path)
    _choose_bic(monkeypatch)
    with _open_binary(target) as binary:
        function = _function(binary)
        address, size = int(function["addr"]), int(function["size"])
        original_code = binary.read_bytes(address, size)
        before = {(r0, nzcv): _emulate(original_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        updated_code = binary.read_bytes(address, size)
        records = mutation_pass.get_records()
        binary.save()

    after = {(r0, nzcv): _emulate(updated_code, 0, r0, nzcv) for r0 in _INPUTS for nzcv in range(16)}
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0].original_disasm == "mov r2, 0", records[0].to_dict())
    expect(records[0].mutated_disasm == "bic r2, r2, r2", records[0].to_dict())
    expect(before == after, "BIC expansion changed full register, NZCV, stack, or return state")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_bic_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    mutation_pass = _new_pass(0.0)
    with _open_binary(target) as binary:
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "zero probability retained a BIC expansion record")
    expect(target.read_bytes() == original_image, "zero probability changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_bic_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    _choose_bic(monkeypatch)
    write_state: dict[str, int] = {}
    with _open_binary(target) as binary:
        function = _function(binary)
        address = int(function["addr"])
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            if not write_state and location == address and real_read(location, len(data)) != data:
                original_bytes = real_read(location, len(data))
                changed_index = next(
                    i for i, (old, new) in enumerate(zip(original_bytes, data, strict=True)) if old != new
                )
                partial_length = changed_index + 1
                expect(partial_length < len(data), "BIC encoding has no partial-write range")
                write_state.update(address=location, size=len(data))
                expect(real_write(location, data[:partial_length]), "could not inject partial BIC write")
                return False
            return real_write(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass(1.0)
        _restrict_to_mov_zero(binary, mutation_pass, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        write_state.get("size") == _A32_INSTRUCTION_WIDTH,
        "BIC profile did not reach the injected partial write",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial BIC write changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_instruction_expansion_bic_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_second_fixture(tmp_path)
    original_image = target.read_bytes()
    _choose_bic(monkeypatch)
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        def capture_structural_baseline(self, *_args: Any) -> dict[str, Any]:
            return {}

        def validate_mutation(self, _binary: Any, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with _open_binary(target) as binary:
        mutation_pass = _new_pass(1.0)
        _restrict_to_mov_zero(binary, mutation_pass, monkeypatch)
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations and validations[0]["mutated_disasm"] == "bic r2, r2, r2", validations)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "validation rejection changed the complete ELF image")


def test_elf_arm32_a32_instruction_expansion_rejects_flag_setting_movs() -> None:
    mutation_pass = InstructionExpansionPass({"probability": 1.0, "seed": 0})
    matches = mutation_pass._match_expansion_pattern({"disasm": "movs r2, 0"}, "arm")

    expect(matches == [], f"flag-setting MOVS unexpectedly matched expansion rules: {matches!r}")
