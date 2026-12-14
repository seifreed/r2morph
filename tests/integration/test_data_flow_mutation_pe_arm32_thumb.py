"""Bounded emulated data-flow evidence for PE ARMNT Thumb leaf functions."""

from __future__ import annotations

import hashlib
import shutil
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
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_section_file_offset, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_data_flow_thumb.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_data_flow_thumb.s"
_FIXTURE_SHA256 = "41bfd8c51ab049523cd2cbf2833181a296cb1d352d9eaa6978e6909fee3e7bd8"
_IMAGE_BASE = 0x400000
_PE_ARMNT_MACHINE = 0x1C4
_PE_ARM_MACHINE = 0x1C0
_BRANCH_FUNCTION_ADDRESS = 0x100A
_MEMORY_FUNCTION_ADDRESS = 0x1018
_THUMB_INSTRUCTION_SIZE = 2
_PAGE_SIZE = 0x1000
_CALLEE_SAVED = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
_EXECUTABLE_REGISTERS = (UC_ARM_REG_R0, *_CALLEE_SAVED, UC_ARM_REG_SP, UC_ARM_REG_LR)


def _emulate_function(code: bytes, address: int, state: dict[int, int], flags: int) -> tuple[int, ...]:
    base = address & ~(_PAGE_SIZE - 1)
    stop = base + 3 * _PAGE_SIZE
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(base, 4 * _PAGE_SIZE)
    emulator.mem_write(address, code)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, base + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM_REG_LR, stop | 1)
    for register, value in state.items():
        emulator.reg_write(register, value)

    def stop_after_return(machine: Any, current_address: int, _size: int, _user_data: object) -> None:
        if current_address == stop:
            machine.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, stop_after_return)
    emulator.emu_start(address | 1, stop + 2, count=128)
    return (
        *(emulator.reg_read(register) for register in _EXECUTABLE_REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000030,
        emulator.reg_read(UC_ARM_REG_PC),
    )


@pytest.mark.integration
def test_pe_armnt_thumb_data_flow_mutates_only_supported_leaf_and_preserves_abi(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target) or {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        functions = binary.get_functions()
        function = next(function for function in functions if function.get("name") == "entry0")
        # Linux r2 6.2.2 does not create separate function records for the
        # local labels in this fixture; query their known source ranges directly
        # so the unsupported branch and memory gates remain covered.
        branch_function = {"name": "branchy", "addr": pe_va(_BRANCH_FUNCTION_ADDRESS, _IMAGE_BASE), "size": 14}
        memory_function = {"name": "memory", "addr": pe_va(_MEMORY_FUNCTION_ADDRESS, _IMAGE_BASE), "size": 10}
        address, size = int(function["addr"]), int(function["size"])
        branch_bytes = binary.read_bytes(branch_function["addr"], branch_function["size"])
        memory_bytes = binary.read_bytes(memory_function["addr"], memory_function["size"])
        original_code = binary.read_bytes(address, size)
        states = (
            ({UC_ARM_REG_R1: 11, UC_ARM_REG_R4: 44, UC_ARM_REG_R5: 55, UC_ARM_REG_R6: 66}, 0x00000000),
            ({UC_ARM_REG_R1: 0x1234, UC_ARM_REG_R4: 7, UC_ARM_REG_R5: 8, UC_ARM_REG_R6: 9}, 0x30000000),
            ({UC_ARM_REG_R1: 0xFFFFFFFF, UC_ARM_REG_R4: 17, UC_ARM_REG_R5: 23, UC_ARM_REG_R6: 42}, 0x90000000),
        )
        before = [_emulate_function(original_code, address, state, flags) for state, flags in states]
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 0})
        branch_candidates = mutation_pass._analyze_candidates(binary, branch_function, "arm32_thumb")
        memory_candidates = mutation_pass._analyze_candidates(binary, memory_function, "arm32_thumb")
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, size)
        after = [_emulate_function(mutated_code, address, state, flags) for state, flags in states]
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original, mutated, strict=True))
        if before_byte != after_byte
    }
    function_file_start = pe_section_file_offset(text, address, _IMAGE_BASE)
    function_file_end = function_file_start + size
    text_file_start = int(text["paddr"])
    text_file_end = text_file_start + int(text["size"])

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pinned ARMNT Thumb fixture and source": _FIXTURE_SOURCE.is_file()
        and hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "machine and Thumb PE identity": header_before.get("machine") == _PE_ARMNT_MACHINE
        and (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32")
        and (reopened_architecture["arch"], reopened_architecture["bits"], reopened_architecture["format"])
        == ("arm", 16, "PE32"),
        "real same-width data-flow mutations": result["mutations_applied"] > 0 and mutated_code != original_code,
        "branch and memory cases are rejected at the analysis gate": branch_function["size"] >= size
        and memory_function["size"] >= size
        and branch_candidates == memory_candidates == [],
        "every rewrite remains 16-bit Thumb": all(
            record.to_dict()["size"] == _THUMB_INSTRUCTION_SIZE for record in mutation_pass.get_records()
        ),
        "only supported entry bytes changed": bool(changed_offsets)
        and changed_offsets <= set(range(function_file_start, function_file_end))
        and changed_offsets <= set(range(text_file_start, text_file_end)),
        "branch and memory functions were rejected unchanged": branch_bytes
        == _read_function_bytes(_FIXTURE, int(branch_function["addr"]), int(branch_function["size"]))
        and memory_bytes == _read_function_bytes(_FIXTURE, int(memory_function["addr"]), int(memory_function["size"]))
        and all(record.function_address == address for record in mutation_pass.get_records()),
        "return value, callee-saved registers, SP, LR, flags and return PC match": before == after
        and all(state[0] == inputs[UC_ARM_REG_R6] for state, (inputs, _flags) in zip(before, states, strict=True)),
        "PE headers and image size preserved": read_pe_header(target) == header_before
        and len(mutated) == len(original),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})


@pytest.mark.integration
def test_data_flow_mutation_rejects_non_armnt_pe_machine_unchanged(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    pe_header = read_pe_header(_FIXTURE) or {}
    machine_offset = int(pe_header["pe_offset"]) + 4
    image[machine_offset : machine_offset + 2] = _PE_ARM_MACHINE.to_bytes(2, "little")
    target.write_bytes(image)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 0})
        result = mutation_pass.apply(binary)

    expect(
        (read_pe_header(target) or {}).get("machine") == _PE_ARM_MACHINE
        and result["skipped"]
        and result["reason"] == "unsupported format"
        and target.read_bytes() == original
        and not mutation_pass.get_records()
    )


@pytest.mark.integration
def test_pe_armnt_thumb_data_flow_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero ARMNT data flow retained mutation records")
    expect(target.read_bytes() == original, "probability-zero ARMNT data flow changed the full image")


@pytest.mark.integration
def test_pe_armnt_thumb_data_flow_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    injected_writes: list[tuple[int, int]] = []
    failure_state: dict[str, Any] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_read = binary.read_bytes
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = real_read(address, len(data))
            if address == failure_state.get("address") and data == failure_state.get("original"):
                return real_write(address, data)
            if data != current:
                if failure_state:
                    return False
                expect(len(data) == _THUMB_INSTRUCTION_SIZE, f"unexpected Thumb rewrite width: {len(data)}")
                if data[:1] == current[:1]:
                    return False
                failure_state.update(address=address, original=current)
                injected_writes.append((address, len(data)))
                expect(real_write(address, data[:1]), "could not inject partial ARMNT Thumb instruction write")
                expect(
                    real_read(address, 1) == data[:1] and data[:1] != current[:1],
                    "failure injection did not leave changed Thumb bytes before rollback",
                )
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(injected_writes), "ARMNT data flow did not reach a rewrite for partial-write injection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained ARMNT data-flow records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_data_flow_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 0})
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=reject_validation,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the ARMNT data-flow record")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained ARMNT data-flow records")
    expect(target.read_bytes() == original, "validator rejection changed the complete ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_data_flow_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 0})
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        raise OSError("injected validation failure")

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="data-flow mutation validation failed") as failure:
            mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the ARMNT data-flow record")
    expect(isinstance(failure.value.__cause__, OSError), "validator exception cause was not preserved")
    expect(not mutation_pass.get_records(), "validator exception retained ARMNT data-flow records")
    expect(target.read_bytes() == original, "validator exception changed the complete ARMNT image")


def _read_function_bytes(path: Path, address: int, size: int) -> bytes:
    with Binary(path) as binary:
        return binary.read_bytes(address, size)
