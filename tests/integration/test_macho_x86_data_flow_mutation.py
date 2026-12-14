"""Object-only evidence for DataFlowMutation on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_data_flow_mutation.o"
_FIXTURE_SHA256 = "15ee23ce24f5cb33de76806811c2a5b1ccb42ad5914e799b5916655ad51c5e70"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_OFFSET = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are defined by the final ADD.
_SEED = 20261203
_INPUT_ECX = (0, 1, 0xFFFFFFFF)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, ecx: int) -> tuple[int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, _INITIAL_EFLAGS)
    emulator.emu_start(_CODE_BASE, return_address, count=32)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes]:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    return target, target.read_bytes()


def _select_entry(binary: Binary) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    entry_address = int(text["vaddr"]) + _ENTRY_OFFSET
    # A nonzero entry is required because the pass intentionally skips address zero.
    binary.r2.cmd(f"af @ {entry_address}")
    binary._functions_cache = None
    return text, binary.get_functions(), entry_address


def _new_pass(probability: float = 1.0) -> DataFlowMutationPass:
    return DataFlowMutationPass({"probability": probability, "max_mutations_per_function": 5, "seed": _SEED})


def _emulated_states(code: bytes) -> list[tuple[int, int, int]]:
    return [_execute_function(code, ecx) for ecx in _INPUT_ECX]


@pytest.mark.integration
def test_macho_x86_data_flow_mutation_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # A nonzero entry is required because the pass intentionally skips address zero.
        entry_address = text_address + _ENTRY_OFFSET
        binary.r2.cmd(f"af @ {entry_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        reopened_bytes = reopened.read_bytes(entry_address, 5)

    original_code = original[text_start + _ENTRY_OFFSET : text_start + text["size"]]
    mutated_code = mutated[text_start + _ENTRY_OFFSET : text_start + text["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic dead-register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["liveness_analysis_used"] == 1
        and result["use_liveness"] is True
        and len(functions) == 1
        and len(records) == 1
        and records[0]["metadata"]["original_register"] == "ecx"
        and records[0]["metadata"]["substitute_register"] == "eax",
        "same-size code mutation preserves object layout": bool(records)
        and records[0]["original_bytes"] != records[0]["mutated_bytes"]
        and reopened_bytes == bytes.fromhex(records[0]["mutated_bytes"])
        and changed_offsets == {text_start + _ENTRY_OFFSET}
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "emulated result, stack, and flags preserved": all(
            _execute_function(original_code, ecx) == _execute_function(mutated_code, ecx) for ecx in (0, 1, 0xFFFFFFFF)
        ),
    }
    expect(
        all(checks.values()),
        {"checks": checks, "result": result, "records": records},
    )


@pytest.mark.integration
def test_macho_x86_data_flow_probability_zero_preserves_full_object(tmp_path: Path) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass(probability=0.0)
    with Binary(target, writable=True) as binary:
        text, _functions, _entry_address = _select_entry(binary)
        code_before = original[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
        result = mutation_pass.apply(binary)
        binary.save()

    code_after = target.read_bytes()[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
    expect(result["mutations_applied"] == 0, f"probability=0 applied Mach-O data-flow changes: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O data-flow records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "probability=0 changed emulated state")


@pytest.mark.integration
def test_macho_x86_data_flow_rejects_unsupported_interrupt_without_writes(tmp_path: Path) -> None:
    target, _fixture = _copy_fixture(tmp_path)

    with Binary(target, writable=True) as binary:
        _text, _functions, entry_address = _select_entry(binary)
        expect(binary.write_bytes(entry_address, b"\xcc"), "could not inject an unsupported INT3 instruction")
        binary.save()

    unsupported_image = target.read_bytes()
    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, functions, _entry_address = _select_entry(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(functions, "INT3 fixture did not produce an analyzed function")
    expect(result["mutations_applied"] == 0, f"function containing INT3 was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "unsupported-instruction rejection retained data-flow records")
    expect(target.read_bytes() == unsupported_image, "unsupported-instruction rejection changed the full object")


@pytest.mark.integration
def test_macho_x86_data_flow_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    write_state: dict[str, Any] = {}
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        text, functions, _entry_address = _select_entry(binary)
        expect(len(functions) == 1, f"expected one analyzed entry function, found {len(functions)}")
        original_code = original[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state and binary.read_bytes(address, len(data)) != data:
                before = binary.read_bytes(address, len(data))
                expect(len(data) > 1, "Mach-O data-flow write is too small for partial-write validation")
                partial_length = max(1, len(data) // 2)
                expect(partial_length < len(data), "could not construct a short data-flow write")
                write_state.update(address=address, original=before, partial_length=partial_length)
                expect(
                    original_write(address, data[:partial_length]),
                    "could not inject partial Mach-O data-flow write",
                )
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_code = target.read_bytes()[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
    expect(write_state, "fixture did not reach a data-flow write")
    expect(result["mutations_applied"] == 0, f"partial data-flow write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained data-flow records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete Mach-O object")
    expect(_emulated_states(mutated_code) == _emulated_states(original_code), "partial-write rollback changed state")


@pytest.mark.integration
def test_macho_x86_data_flow_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target, original = _copy_fixture(tmp_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
    )

    with Binary(target, writable=True) as binary:
        text, functions, _entry_address = _select_entry(binary)
        original_code = original[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
        expect(len(functions) == 1, f"expected one analyzed entry function, found {len(functions)}")
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_code = target.read_bytes()[text["paddr"] + _ENTRY_OFFSET : text["paddr"] + text["size"]]
    expect(validations, "Mach-O x86 data-flow mutation did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained data-flow records")
    expect(target.read_bytes() == original, "validator rejection changed the complete Mach-O object")
    expect(_emulated_states(mutated_code) == _emulated_states(original_code), "validator rollback changed state")
