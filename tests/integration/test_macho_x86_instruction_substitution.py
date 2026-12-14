"""Structural evidence for instruction substitution in Mach-O i386 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.session import MorphSession
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_nop_insertion.o"
_FIXTURE_SHA256 = "b6452abdf552c924300dae24f439fc66eef95ac2b544a12a58cc74001028bc31"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ORIGINAL_INSTRUCTION = bytes.fromhex("89c0")
_MUTATED_INSTRUCTION = bytes.fromhex("9090")
_CONFIG = {
    "probability": 1.0,
    "max_substitutions_per_function": 20,
    "force_different": True,
    "strict_size": False,
    "seed": 0,
}


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes]:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    return target, target.read_bytes()


def _select_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    function = next(function for function in binary.get_functions() if function["addr"] == text["vaddr"])
    return text, function


def _new_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass({**_CONFIG, "probability": probability})


def _emulated_states(code: bytes) -> list[tuple[Any, ...]]:
    return [
        emulate_macho_x86_function(code, eax=eax, eflags=flags)
        for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
        for flags in independent_eflags_states()
    ]


@pytest.mark.integration
def test_macho_x86_instruction_substitution_mutates_one_object_instruction(tmp_path: Path) -> None:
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
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "strict_size": False,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        code_before = original[text_start : text_start + text["size"]]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_offsets = {text_start + 8, text_start + 9}
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + 8, 2)
        code_after = reopened.read_bytes(text_address, text["size"])

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "exactly one distinct instruction substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["candidates_found"] == 1,
        "same-width instruction bytes": original[text_start + 8 : text_start + 10] == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _MUTATED_INSTRUCTION,
        "only the fixture's self-move encoding changed": changed_offsets == expected_offsets,
        "object size and header preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated function observables preserved": all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(code_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_x86_instruction_substitution_probability_zero_preserves_full_object(tmp_path: Path) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass(probability=0.0)
    with Binary(target, writable=True) as binary:
        text, _function = _select_function(binary)
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        result = mutation_pass.apply(binary)
        binary.save()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    expect(result["mutations_applied"] == 0, f"probability=0 applied Mach-O x86 substitution: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86 substitution records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "probability=0 changed emulated state")


@pytest.mark.integration
def test_macho_x86_instruction_substitution_rejects_unassemblable_candidate_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _select_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        monkeypatch.setattr(binary, "assemble", lambda *_args, **_kwargs: b"")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["candidates_found"] == 1, f"fixture did not produce the expected candidate: {result!r}")
    expect(result["mutations_applied"] == 0, f"unassemblable replacement was applied: {result!r}")
    expect(not mutation_pass.get_records(), "unassemblable candidate retained mutation records")
    expect(target.read_bytes() == original, "unassemblable candidate changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_x86_instruction_substitution_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass()
    failed_write: list[int] = []

    with Binary(target, writable=True) as binary:
        text, function = _select_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        # Exercise the byte-write rollback path with the fixture's known two-byte
        # equivalent, even though the default chosen encoding may be one byte.
        monkeypatch.setattr(mutation_pass, "_assemble_equivalent", lambda *_args: _MUTATED_INSTRUCTION)
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not failed_write and data != _ORIGINAL_INSTRUCTION:
                expect(len(data) > 1, "Mach-O x86 substitution is too small for partial-write validation")
                expect(real_write(address, data[:1]), "could not inject partial Mach-O x86 write")
                failed_write.append(address)
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    expect(failed_write, "Mach-O x86 substitution did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial Mach-O x86 write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O x86 write retained mutation records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "partial-write rollback changed state")


@pytest.mark.integration
def test_macho_x86_instruction_substitution_validator_rejection_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, original = _copy_fixture(tmp_path)
    session = MorphSession(tmp_path / "macho-x86-substitution-rejection")
    target = session.start(source)
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(target, writable=True) as binary:
        text, function = _select_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        result = mutation_pass.apply(binary)
        binary.save()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    expect(validations, "Mach-O x86 substitution did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O x86 mutation records")
    expect(target.read_bytes() == original, "validator rejection changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "validator rollback changed state")
    expect(session.cleanup(), "validator-rejection session cleanup failed")
