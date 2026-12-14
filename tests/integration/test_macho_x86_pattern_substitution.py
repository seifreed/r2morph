"""Object-only evidence for PatternSubstitution on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.session import MorphSession
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_pattern_substitution.o"
_FIXTURE_SHA256 = "522ef07461c11cef576db131b35cba9ead0ef1f39026f46097617eedbd4340bf"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_FUNCTION_SIZE = 16
_SEED = 0
_ORIGINAL_INSTRUCTION = bytes.fromhex("83e000")
_MUTATED_INSTRUCTION = bytes.fromhex("29c090")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _analyze_macho_x86_fixture(binary: Binary) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    # radare2 does not discover functions in this object without a symbol table.
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    functions = binary.get_functions()
    return text, functions


@pytest.mark.integration
def test_macho_x86_pattern_substitution_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text, functions = _analyze_macho_x86_fixture(binary)
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        mutation_pass = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": _SEED}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    mutation_address = records[0]["start_address"] if len(records) == 1 else -1
    mutation_offset = text_start + mutation_address - text_address
    expected_offsets = set(range(mutation_offset, mutation_offset + len(_ORIGINAL_INSTRUCTION)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(mutation_address, len(_MUTATED_INSTRUCTION))
        reopened_disassembly = reopened.r2.cmdj(f"pdj 8 @ {text_address}")

    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic pattern substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "and eax, 0"
        and records[0]["mutated_disasm"] == "sub eax, eax"
        and records[0]["original_bytes"] == _ORIGINAL_INSTRUCTION.hex()
        and records[0]["mutated_bytes"] == _MUTATED_INSTRUCTION.hex(),
        "exact substitution and NOP fill": original[mutation_offset : mutation_offset + len(_ORIGINAL_INSTRUCTION)]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _MUTATED_INSTRUCTION
        and reopened_disassembly[2]["disasm"] == "sub eax, eax"
        and reopened_disassembly[3]["disasm"] == "nop",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated function observables preserved": all(
            emulate_macho_x86_function(original[text_start : text_start + text["size"]], eax=eax, eflags=flags)
            == emulate_macho_x86_function(mutated[text_start : text_start + text["size"]], eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "instruction_bytes": mutated_instruction.hex(),
            "disassembly": reopened_disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_offsets": sorted(expected_offsets),
        },
    )


@pytest.mark.integration
def test_macho_x86_pattern_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _analyze_macho_x86_fixture(binary)
        mutation_pass = PatternSubstitutionPass(
            {"probability": 0.0, "max_substitutions_per_function": 1, "seed": _SEED}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 mutated the Mach-O i386 object: {result!r}")
    expect(not records, "probability=0 retained Mach-O i386 PatternSubstitution records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    attempted: list[tuple[int, int]] = []
    partial_original: bytes | None = None

    with Binary(target, writable=True) as binary:
        _analyze_macho_x86_fixture(binary)
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_original
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not attempted:
                attempted.append((address, len(data)))
                partial_original = current
                expect(len(data) > 1, "fixture did not reach a multi-byte PatternSubstitution write")
                expect(real_write_bytes(address, data[:1]), "could not inject the partial PatternSubstitution write")
                return False
            if address == attempted[0][0] and data == partial_original:
                return real_write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": _SEED}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(attempted, "fixture did not attempt a PatternSubstitution write")
    expect(result["mutations_applied"] == 0, f"partial PatternSubstitution write was counted: {result!r}")
    expect(not records, "partial PatternSubstitution write retained mutation records")
    expect(target.read_bytes() == original, "partial write changed the full Mach-O i386 image")


@pytest.mark.integration
def test_macho_x86_pattern_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, original_path)
    original = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-pattern-substitution-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": _SEED})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        _analyze_macho_x86_fixture(binary)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(validation_calls, "Mach-O i386 PatternSubstitution did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected PatternSubstitution was counted: {result!r}")
    expect(not records, "validator rejection retained Mach-O i386 PatternSubstitution records")
    expect(working_path.read_bytes() == original, "validator rejection changed the full Mach-O i386 image")
