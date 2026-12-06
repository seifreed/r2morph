"""Bounded emulated CFF evidence for PE ARMNT Thumb."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.integration.test_pe_armnt_thumb_opaque_predicates import (
    _FIXTURE,
    _PREDICATE_RVA,
    _emulate,
)
from tests.utils.assertions import expect

_NOP_RUN = bytes.fromhex("00bf00bf00bf")
_BRANCH_OVER_DEAD_CODE = bytes.fromhex("01e0e446e446")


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
        original_text = binary.read_bytes(start, size)
        inputs = (0, 1, 0x12345678, 0xFFFFFFFF)
        before = {(value, flags): _emulate(original, sections, value, flags) for value in inputs for flags in range(16)}

        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "opaque_predicate_density": 1, "seed": 31}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(start, size)
        mutated_image = original[:offset] + mutated_text + original[offset + size :]
        after = {
            (value, flags): _emulate(mutated_image, sections, value, flags) for value in inputs for flags in range(16)
        }
        support = mutation_pass.get_support()
        binary.save()

    predicate_offset = offset + _PREDICATE_RVA - start
    changed = {index for index, (old, new) in enumerate(zip(original, target.read_bytes(), strict=True)) if old != new}
    expect(result["mutations_applied"] == 1 and len(records) == 1, result)
    expect(mutated_text[_PREDICATE_RVA - start : _PREDICATE_RVA - start + 6] == _BRANCH_OVER_DEAD_CODE)
    expect(before == after, "CFF changed PE ARMNT Thumb register, flag, stack, or return state")
    expect(changed and changed <= set(range(predicate_offset, predicate_offset + 6)), changed)
    expect(support.supports("PE", "arm"), support)
    expect(original_text[_PREDICATE_RVA - start : _PREDICATE_RVA - start + 6] == _NOP_RUN)


@pytest.mark.integration
def test_pe_armnt_thumb_control_flow_flattening_rejects_non_nop_prefix_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        expect(binary.write_bytes(_PREDICATE_RVA, bytes.fromhex("0720") + _NOP_RUN[2:]))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        prefix_offset = int(text["paddr"]) + _PREDICATE_RVA - int(text["vaddr"])
        mutation_pass = ControlFlowFlatteningPass({"probability": 1.0, "seed": 31})
        mutation_pass.apply(binary)
        after = binary.read_bytes(_PREDICATE_RVA, len(_NOP_RUN))
        binary.save()

    before_prefix = before[prefix_offset : prefix_offset + len(_NOP_RUN)]
    expect(before_prefix[:2] == bytes.fromhex("0720") and after[:2] == before_prefix[:2])
