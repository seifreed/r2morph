"""Bounded emulated CFF evidence for PE ARMNT Thumb."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.integration.test_pe_armnt_thumb_opaque_predicates import (
    _FIXTURE,
    _IMAGE_BASE,
    _PREDICATE_RVA,
    _emulate,
)
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_section_address, pe_section_file_offset

_NOP_RUN = bytes.fromhex("00bf00bf00bf")
_BRANCH_OVER_DEAD_CODE = bytes.fromhex("01e0e446e446")
_VALID_SUFFIX_REWRITE = bytes.fromhex("00e0e446")
_INPUTS = (0, 1, 0x12345678, 0xFFFFFFFF)


def _configured_pass(probability: float = 1.0) -> ControlFlowFlatteningPass:
    return ControlFlowFlatteningPass(
        {"probability": probability, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
    )


def _observable_states(image: bytes, sections: list[dict[str, Any]]) -> dict[tuple[int, int], Any]:
    return {(value, flags): _emulate(image, sections, value, flags) for value in _INPUTS for flags in range(16)}


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        start, size, offset = int(text["vaddr"]), int(text["size"]), int(text["paddr"])
        start_rva = pe_rva(start, _IMAGE_BASE)
        start_address = pe_section_address(text, start, _IMAGE_BASE)
        original_text = binary.read_bytes(start_address, size)
        before = _observable_states(original, sections)

        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(start_address, size)
        mutated_image = original[:offset] + mutated_text + original[offset + size :]
        after = _observable_states(mutated_image, sections)
        support = mutation_pass.get_support()
        binary.save()

    predicate_offset = pe_section_file_offset(text, _PREDICATE_RVA, _IMAGE_BASE)
    changed = {index for index, (old, new) in enumerate(zip(original, target.read_bytes(), strict=True)) if old != new}
    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(mutated_text[_PREDICATE_RVA - start_rva : _PREDICATE_RVA - start_rva + 6] == _BRANCH_OVER_DEAD_CODE)
    expect(before == after, "CFF changed PE ARMNT Thumb register, flag, stack, or return state")
    expect(changed and changed <= set(range(predicate_offset, predicate_offset + 6)), changed)
    expect(support.supports("PE", "arm"), support)
    expect(original_text[_PREDICATE_RVA - start_rva : _PREDICATE_RVA - start_rva + 6] == _NOP_RUN)


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_rejects_non_nop_prefix_and_mutates_only_valid_suffix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        expect(
            binary.write_bytes(
                pe_section_address(text, _PREDICATE_RVA, _IMAGE_BASE), bytes.fromhex("0720") + _NOP_RUN[2:]
            )
        )
        binary.save()

    before = target.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        mutation_pass = _configured_pass(probability=1.0)
        candidate_address = pe_section_address(text, _PREDICATE_RVA, _IMAGE_BASE)
        suffix_address = candidate_address + 2
        suffix_file_offset = pe_section_file_offset(text, _PREDICATE_RVA + 2, _IMAGE_BASE)
        sections = binary.get_sections()
        before_states = _observable_states(before, sections)
        owner = [
            function
            for function in binary.get_functions()
            if int(function["addr"]) <= candidate_address < int(function["addr"]) + int(function["size"])
        ]
        expect(len(owner) == 1, f"expected one function for the pinned Thumb candidate, got {owner!r}")
        candidates = mutation_pass._select_candidates(binary, owner)
        expect(len(candidates) == 1, f"pinned Thumb function was not selected: {candidates!r}")
        monkeypatch.setattr(mutation_pass, "_select_candidates", lambda _binary, _functions: candidates)
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        mutated_image = before[: int(text["paddr"])] + mutated_text + before[int(text["paddr"]) + int(text["size"]) :]
        after_states = _observable_states(mutated_image, sections)
        binary.save()

    changed_offsets = {
        index for index, (old, new) in enumerate(zip(before, target.read_bytes(), strict=True)) if old != new
    }
    text_start_rva = pe_rva(int(text["vaddr"]), _IMAGE_BASE)
    predicate_offset = _PREDICATE_RVA - text_start_rva
    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(mutated_text[predicate_offset : predicate_offset + 6] == bytes.fromhex("0720") + _VALID_SUFFIX_REWRITE)
    expect(before_states == after_states, "safe suffix rewrite changed PE ARMNT Thumb observables")
    expected_changed_offsets = {
        suffix_file_offset + index
        for index, (old, new) in enumerate(
            zip(
                before[suffix_file_offset : suffix_file_offset + len(_VALID_SUFFIX_REWRITE)],
                _VALID_SUFFIX_REWRITE,
                strict=True,
            )
        )
        if old != new
    }
    expect(changed_offsets == expected_changed_offsets, changed_offsets)
    expect(write_attempts == [(suffix_address, _VALID_SUFFIX_REWRITE)], write_attempts)


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        before = _observable_states(original, sections)
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARMNT Thumb CFF records")
    expect(target.read_bytes() == original, "probability=0 changed the complete PE ARMNT Thumb image")
    expect(_observable_states(target.read_bytes(), sections) == before, "probability=0 changed emulated state")


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        predicate_address = pe_section_address(text, _PREDICATE_RVA, _IMAGE_BASE)
        real_read = binary.read_bytes
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and address == predicate_address and real_read(address, len(data)) != data:
                original_bytes = real_read(address, len(data))
                first_changed = next(
                    index
                    for index, (before_byte, after_byte) in enumerate(zip(original_bytes, data, strict=True))
                    if before_byte != after_byte
                )
                partial_length = first_changed + 1
                expect(partial_length < len(data), "Thumb CFF mutation has no partial-write range")
                write_state.update(size=len(data), partial_length=partial_length)
                expect(real_write(address, data[:partial_length]), "could not inject partial Thumb CFF write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size") == len(_NOP_RUN), "Thumb CFF did not reach the injected partial write")
    expect(result["mutations_applied"] == 0 and result["functions_mutated"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained Thumb CFF records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete PE image")
    expect(_observable_states(target.read_bytes(), sections) == _observable_states(original, sections))


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        before = _observable_states(original, sections)
        mutation_pass = _configured_pass()
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Thumb CFF did not reach validator rejection")
    expect(
        result["mutations_applied"] == 0
        and result["functions_mutated"] == 0
        and result["validation_status"] == "rejected",
        result,
    )
    expect(not mutation_pass.get_records(), "validator rejection retained Thumb CFF records")
    expect(target.read_bytes() == original, "validator rejection changed the complete PE image")
    expect(_observable_states(target.read_bytes(), sections) == before, "validator rollback changed emulated state")
