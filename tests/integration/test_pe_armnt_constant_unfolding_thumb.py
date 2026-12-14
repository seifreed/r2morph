"""Bounded structural and emulated evidence for Thumb register zeroing."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R1

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.constant_unfolding_helpers import unfold_zero
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_constant_unfolding_thumb.exe"
_FIXTURE_SHA256 = "bbb6c3929626e01ab3a035af3a791f5bdf63de36d8d21a09ded7ceeb4d2fd375"
_PE_ARMNT_MACHINE = 0x1C4
_FUNCTION_SIZE = 20
_EXECUTED_INSTRUCTION_COUNT = 8  # Stop before nop and bx lr; this is not a native return test.
_INSTRUCTION_OFFSET = 0
_ORIGINAL_INSTRUCTION = bytes.fromhex("0021")
_REWRITTEN_INSTRUCTION = bytes.fromhex("4940")
_INITIAL_FLAG_SETS = tuple(flags << 28 for flags in range(16))


def _configured_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": probability,
            "max_unfolds_per_function": 1,
            "seed": 0,
        }
    )


@pytest.mark.parametrize(
    "arch_info",
    (
        {"arch": "arm", "format": "ELF"},
        {"arch": "arm", "format": "MACH0"},
        {"arch": "x86", "format": "PE32"},
    ),
)
def test_thumb_zero_unfold_keeps_other_architecture_forms(arch_info: dict[str, Any]) -> None:
    class _OtherArchitecture:
        def get_arch_info(self) -> dict[str, Any]:
            return arch_info

    result = unfold_zero("r1", 16, _OtherArchitecture(), 0)
    expect(result in (["xor r1, r1"], ["sub r1, r1"], ["and r1, 0"]))


def test_thumb_zero_unfold_does_not_target_high_registers() -> None:
    class _PEThumb:
        def get_arch_info(self) -> dict[str, Any]:
            return {"arch": "arm", "format": "PE32"}

    expect(unfold_zero("r8", 16, _PEThumb(), 0) != ["eors r8, r8"])


def _emulate_function_body(code: bytes, initial_flags: int) -> tuple[int, int]:
    base = 0x1000
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 0x1000)
    emulator.mem_write(base, code)
    emulator.reg_write(UC_ARM_REG_CPSR, initial_flags | 0x30)
    emulator.emu_start(base | 1, base + len(code), count=_EXECUTED_INSTRUCTION_COUNT)
    return emulator.reg_read(UC_ARM_REG_R1), emulator.reg_read(UC_ARM_REG_CPSR)


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_preserves_thumb_register_and_flags(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target) or {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        functions = binary.get_functions()
        function = next(function for function in functions if int(function["addr"]) == entry)
        original_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_code = binary.read_bytes(entry, _FUNCTION_SIZE)
        binary.save()

    mutated = target.read_bytes()
    instruction_file_offset = int(text["paddr"]) + _INSTRUCTION_OFFSET
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _REWRITTEN_INSTRUCTION, strict=True))
        if before != after
    }
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_instruction = reopened.read_bytes(entry + _INSTRUCTION_OFFSET, len(_REWRITTEN_INSTRUCTION))
        reopened_function = next(function for function in reopened.get_functions() if int(function["addr"]) == entry)
        persisted_code = reopened.read_bytes(entry, _FUNCTION_SIZE)

    original_states = tuple(_emulate_function_body(original_code, flags) for flags in _INITIAL_FLAG_SETS)
    mutated_states = tuple(_emulate_function_body(mutated_code, flags) for flags in _INITIAL_FLAG_SETS)
    checks = {
        "pinned ARMNT Thumb fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT Thumb target": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32")
        and (reopened_architecture["arch"], reopened_architecture["bits"], reopened_architecture["format"])
        == ("arm", 16, "PE32"),
        "minimum-size entry function": function["size"] == reopened_function["size"] == _FUNCTION_SIZE,
        "one same-width zero unfold": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["constants_unfolded"] == 1
        and result["size_increase"] == 0
        and len(records) == 1
        and records[0]["original_disasm"] == "movs r1, 0"
        and records[0]["mutated_disasm"] == "eors r1, r1",
        "exact two-byte encodings persisted": original_code[_INSTRUCTION_OFFSET : _INSTRUCTION_OFFSET + 2]
        == _ORIGINAL_INSTRUCTION
        and persisted_instruction == _REWRITTEN_INSTRUCTION,
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "PE header and file size preserved": read_pe_header(target) == header_before and len(mutated) == len(original),
        "Unicorn R1 and CPSR preserved": original_states == mutated_states
        and all(state[0] == 0 for state in original_states)
        and all(
            state[1] & 0xF0000030 == 0x40000030 | initial_flags & 0x30000000
            for state, initial_flags in zip(original_states, _INITIAL_FLAG_SETS, strict=True)
        )
        and persisted_code == mutated_code,
    }
    expect(
        all(checks.values()),
        checks | {"actual changed offsets": sorted(changed_offsets), "expected offsets": sorted(expected_offsets)},
    )


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = _configured_pass(probability=0.0).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == original, "probability zero changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_rejects_unsupported_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        expect(binary.write_bytes(entry, bytes.fromhex("0121")), "could not build unsupported Thumb candidate")
        original = target.read_bytes()
        writes: list[tuple[int, bytes]] = []
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "unsupported Thumb constant retained a mutation record")
    expect(not writes, f"unsupported Thumb constant attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "unsupported Thumb constant changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        address = int(text["vaddr"]) + _INSTRUCTION_OFFSET
        original_instruction = binary.read_bytes(address, len(_ORIGINAL_INSTRUCTION))
        real_write = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append((write_address, bytes(data[:1])))
                expect(real_write(write_address, data[:1]), "could not inject partial Thumb write")
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes and len(partial_writes[0][1]) == 1, "fixture did not reach a partial Thumb write")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a constant-unfold record")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_constant_unfolding_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    validation_images: list[bytes] = []
    mutation_pass = _configured_pass()

    def reject_mutation(binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        validations.append(record)
        validation_images.append(binary.read_bytes(int(record["start_address"]), len(_ORIGINAL_INSTRUCTION)))
        return SimpleNamespace(passed=False)

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=reject_mutation,
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the PE ARMNT constant unfold")
    expect(validation_images == [_REWRITTEN_INSTRUCTION], validation_images)
    expect(validations[0]["original_bytes"] == _ORIGINAL_INSTRUCTION.hex(), validations)
    expect(validations[0]["mutated_bytes"] == _REWRITTEN_INSTRUCTION.hex(), validations)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained a constant-unfold record")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete PE ARMNT image")
