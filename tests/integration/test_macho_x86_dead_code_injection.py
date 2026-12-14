"""Structural evidence for dead-code replacement in Mach-O i386 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_dead_code_injection.o"
_FIXTURE_SHA256 = "383bbabf2d95794efa293d0466d620a4ee9faccbaee480d1980cbeb71121860c"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_FUNCTION_SIZE = 20
_PADDING_OFFSET = 3
_ORIGINAL_PADDING = bytes.fromhex("9090")
_MUTATED_PADDING = bytes.fromhex("89f6")
_CONFIG = {
    "probability": 1.0,
    "max_injections_per_function": 1,
    "min_padding_size": 2,
    "code_complexity": "medium",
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


def _new_pass(probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass({**_CONFIG, "probability": probability})


def _emulated_states(code: bytes) -> list[tuple[Any, ...]]:
    return [
        emulate_macho_x86_function(code, eax=eax, eflags=flags)
        for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
        for flags in independent_eflags_states()
    ]


@pytest.mark.integration
def test_macho_x86_dead_code_injection_replaces_only_object_padding(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        function = next(function for function in binary.get_functions() if function["addr"] == text_address)
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 2,
                "code_complexity": "medium",
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    padding_offset = text_start + _PADDING_OFFSET
    expected_offsets = {
        padding_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_PADDING, _MUTATED_PADDING, strict=True))
        if before != after
    }
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_disassembly = reopened.r2.cmdj(f"pdj 1 @ {text['vaddr'] + _PADDING_OFFSET}")[0]["disasm"]
        mutated_padding = reopened.read_bytes(text["vaddr"] + _PADDING_OFFSET, len(_MUTATED_PADDING))
        code_after = reopened.read_bytes(text["vaddr"], text["size"])
    code_before = original[text_start : text_start + text["size"]]

    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "20-byte function with one two-byte padding run": function["size"] == _FUNCTION_SIZE
        and original[text_start + _PADDING_OFFSET : text_start + _PADDING_OFFSET + 2] == _ORIGINAL_PADDING,
        "one same-width dead-code replacement": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["injection_points_found"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == _ORIGINAL_PADDING.hex()
        and records[0]["mutated_bytes"] == _MUTATED_PADDING.hex(),
        "self-MOV preserves the selected register": mutated_padding == _MUTATED_PADDING
        and mutated_disassembly == "mov esi, esi",
        "only the padding bytes changed": changed_offsets == expected_offsets,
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
        {
            "checks": checks,
            "result": result,
            "records": records,
            "mutated_padding": mutated_padding.hex(),
            "mutated_disassembly": mutated_disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_offsets": sorted(expected_offsets),
        },
    )


@pytest.mark.integration
def test_macho_x86_dead_code_injection_probability_zero_preserves_full_object(tmp_path: Path) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass(probability=0.0)
    with Binary(target, writable=True) as binary:
        text, _compute_function = _select_function(binary)
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        result = mutation_pass.apply(binary)
        binary.save()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    expect(result["mutations_applied"] == 0, f"probability=0 mutated Mach-O x86 padding: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86 mutation records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "probability=0 changed emulated state")


@pytest.mark.integration
def test_macho_x86_dead_code_injection_rejects_referenced_padding_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass()
    with Binary(target, writable=True) as binary:
        _text, function = _select_function(binary)
        real_cmdj = binary.r2.cmdj
        queried: list[str] = []

        def referenced_padding(command: str) -> Any:
            queried.append(command)
            if command.startswith("axtj @ "):
                return [{"from": function["addr"]}]
            return real_cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", referenced_padding)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(any(command.startswith("axtj @ ") for command in queried), "fixture did not check padding references")
    expect(result["mutations_applied"] == 0, f"referenced Mach-O x86 padding was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "rejected referenced padding retained mutation records")
    expect(target.read_bytes() == original, "rejected referenced padding changed the complete object")


@pytest.mark.integration
def test_macho_x86_dead_code_injection_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original = _copy_fixture(tmp_path)
    mutation_pass = _new_pass()
    failed_write: list[int] = []

    with Binary(target, writable=True) as binary:
        text, function = _select_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not failed_write and data != _ORIGINAL_PADDING:
                expect(len(data) > 1, "Mach-O x86 candidate is too small for a partial-write test")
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

    expect(failed_write, "Mach-O x86 DCI did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial Mach-O x86 write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O x86 write retained mutation records")
    expect(target.read_bytes() == original, "partial Mach-O x86 write rollback changed the full object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "partial-write rollback changed state")


@pytest.mark.integration
def test_macho_x86_dead_code_injection_validator_rejection_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        text, function = _select_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        code_before = binary.read_bytes(text["vaddr"], text["size"])
        result = mutation_pass.apply(binary)
        binary.save()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        code_after = reopened.read_bytes(text["vaddr"], text["size"])

    expect(validations, "Mach-O x86 DCI did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected Mach-O x86 DCI was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O x86 mutation records")
    expect(target.read_bytes() == original, "validator rejection changed the complete Mach-O object")
    expect(_emulated_states(code_after) == _emulated_states(code_before), "validator rollback changed emulated state")
