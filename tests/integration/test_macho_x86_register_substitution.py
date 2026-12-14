"""Structural evidence for register substitution in Mach-O i386 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.session import MorphSession
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_register_substitution.o"
_FIXTURE_SHA256 = "b21f0047727fa0bad64f8d19e075017b3dd3a46f4af3563effa420fe1d4edf41"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ORIGINAL_INSTRUCTION = bytes.fromhex("89c9")
_MUTATED_INSTRUCTION = bytes.fromhex("89d2")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_function(binary: Binary) -> tuple[int, int, dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    text_start = int(text["paddr"])
    text_address = int(text["vaddr"])
    binary.r2.cmd(f"af @ {text_address}")
    binary._functions_cache = None
    functions = [function for function in binary.get_functions() if function["addr"] == text_address]
    expect(len(functions) == 1, f"expected one fixture function, got {functions!r}")
    return text_start, text_address, functions[0]


def _select_single_register_rewrite(
    mutation_pass: RegisterSubstitutionPass,
    binary: Binary,
    function: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
    mutation_pass._reset_random()
    selected = mutation_pass._select_candidates(binary, [function], "x86")
    expect(len(selected) == 1, f"fixture did not expose one register rewrite: {selected!r}")
    _function, instructions, register_pairs = selected[0]
    expect(len(register_pairs) == 1, f"fixture did not expose one register pair: {selected!r}")
    monkeypatch.setattr(mutation_pass, "_select_candidates", lambda _binary, _functions, _arch: selected)
    return instructions, register_pairs


def _new_pass(probability: float = 1.0) -> RegisterSubstitutionPass:
    return RegisterSubstitutionPass(
        {
            "probability": probability,
            "max_substitutions_per_function": 20,
            "respect_calling_convention": True,
            "seed": 0,
        }
    )


@pytest.mark.integration
def test_macho_x86_register_substitution_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        instruction_address = text_address + 3
        mutation_pass = RegisterSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "respect_calling_convention": True,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_offset = text_start + 3
    expected_offsets = {instruction_offset + 1}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(instruction_address, 2)
        code_after = reopened.read_bytes(text_address, text["size"])
    code_before = original[text_start : text_start + text["size"]]

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["registers_substituted"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov ecx, ecx"
        and records[0]["mutated_disasm"] == "mov edx, edx",
        "same-width self-MOV encoding": original[instruction_offset : instruction_offset + 2] == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _MUTATED_INSTRUCTION,
        "only the selected instruction encoding changed": changed_offsets == expected_offsets,
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated function observables preserved": all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(code_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
    }
    expect(
        all(checks.values()),
        {"checks": checks, "changed_offsets": sorted(changed_offsets), "expected_offsets": sorted(expected_offsets)},
    )


@pytest.mark.integration
def test_macho_x86_register_substitution_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _prepare_function(binary)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _new_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained register-substitution records")
    expect(not writes, f"probability=0 attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_register_substitution_unsupported_encoding_is_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text_start, _text_address, function = _prepare_function(binary)
        _instructions, pairs = _select_single_register_rewrite(mutation_pass, binary, function, monkeypatch)
        expect(pairs == [("ecx", "edx")], f"unexpected fixture register rewrite: {pairs!r}")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        # An empty assembly result represents an unsupported replacement encoding.
        monkeypatch.setattr(binary, "assemble", lambda *_args, **_kwargs: b"")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "unsupported rewrite retained register-substitution records")
    expect(not writes, f"unsupported rewrite attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "unsupported rewrite changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_register_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text_start, _text_address, function = _prepare_function(binary)
        instructions, pairs = _select_single_register_rewrite(mutation_pass, binary, function, monkeypatch)
        prepared = mutation_pass._prepare_substitution(binary, function, instructions, *pairs[0])
        expect(prepared is not None and len(prepared) == 1, f"fixture rewrite was not singular: {prepared!r}")
        instruction = prepared[0][0]
        address = int(instruction["addr"])
        original_instruction = binary.read_bytes(address, int(instruction["size"]))
        write_bytes = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append((write_address, bytes(data[:1])))
                expect(write_bytes(write_address, data[:1]), "could not inject partial Mach-O i386 write")
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(address, len(original_instruction)) == original_instruction)

    expect(partial_writes and len(partial_writes[0][1]) == 1, "fixture did not reach a partial replacement write")
    expect(result["mutations_applied"] == result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained register-substitution records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_register_substitution_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = MorphSession(tmp_path / "macho-x86-register-substitution-validation")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()

    with Binary(working_path, writable=True) as binary:
        _text_start, _text_address, function = _prepare_function(binary)
        _select_single_register_rewrite(mutation_pass, binary, function, monkeypatch)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O i386 register substitution did not reach validator rejection")
    expect(
        all(record["original_bytes"] != record["mutated_bytes"] for record in validations),
        "validator did not inspect changed register-substitution bytes",
    )
    expect(result["mutations_applied"] == result["registers_substituted"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained register-substitution records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the complete Mach-O i386 image")
    expect(session.cleanup(), "Mach-O i386 register-substitution validation cleanup failed")
