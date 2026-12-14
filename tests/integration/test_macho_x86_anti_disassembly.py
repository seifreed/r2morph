"""Structural, object-only evidence for AntiDisassembly on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_anti_disassembly.o"
_FIXTURE_SHA256 = "b8020f78ebfb1a9c2298d4a00647abd42b720d46899bdcd481464891adfabc3f"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ORIGINAL_PADDING = bytes.fromhex("90909090")
_MUTATED_DECOY = bytes.fromhex("eb02e800")


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_object_function(binary: Binary) -> tuple[int, int, int]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    text_start = int(text["paddr"])
    text_address = int(text["vaddr"])
    binary.r2.cmd(f"af @ {text_address}")
    binary._functions_cache = None
    functions = binary.get_functions()
    expect(functions, "radare2 did not create the Mach-O i386 object function")
    return text_start, text_address, int(text["size"])


@pytest.mark.integration
def test_macho_x86_anti_disassembly_mutates_nop_padding_in_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text_start, text_address, text_size = _prepare_object_function(binary)
        architecture = _architecture(binary)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 3, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    mutation_address = records[0]["start_address"] if len(records) == 1 else -1
    mutation_offset = text_start + mutation_address - text_address
    expected_offsets = set(range(mutation_offset, mutation_offset + len(_MUTATED_DECOY)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_decoy = reopened.read_bytes(mutation_address, len(_MUTATED_DECOY))
        code_after = reopened.read_bytes(text_address, text_size)
    code_before = original[text_start : text_start + text_size]

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one anti-disassembly insertion": result["total_injections"] == 1
        and len(records) == 1
        and records[0]["original_bytes"] == _ORIGINAL_PADDING.hex()
        and records[0]["mutated_bytes"] == _MUTATED_DECOY.hex(),
        "NOP padding changed to expected decoy": original[mutation_offset : mutation_offset + 4] == _ORIGINAL_PADDING
        and mutated_decoy == _MUTATED_DECOY,
        "only the selected padding changed": changed_offsets == expected_offsets,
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
def test_macho_x86_anti_disassembly_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 3, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected an anti-disassembly decoy: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained anti-disassembly records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_anti_disassembly_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_attempts: list[tuple[int, int]] = []

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if not write_attempts and data != current:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "Mach-O i386 anti-disassembly write is too short to fail partially")
                expect(write_bytes(address, data[:1]), "could not inject a partial Mach-O i386 cave write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 3, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "anti-disassembly did not attempt a cave write")
    expect(result["total_injections"] == 0, f"partial injection was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial injection retained an anti-disassembly record")
    expect(target.read_bytes() == original, "partial write changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_anti_disassembly_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 3, "seed": 4})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(target, writable=True) as binary:
        _prepare_object_function(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validation rejection did not exercise an anti-disassembly insertion")
    expect(result["total_injections"] == 0, f"rejected injection was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained anti-disassembly records")
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O i386 object")
