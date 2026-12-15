"""Object-only behavioral evidence for StackStrings on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import StackStringsPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_stack_strings.o"
_FIXTURE_SHA256 = "632d781ef7ce5ebd17fbb2d63c313e39c25210001b80b28082a8e12102265e00"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_DATA_BASE = 0x3000
_STACK_BASE = 0x5000
_INITIAL_ESP_OFFSET = 0x800
_RETURN_ADDRESS = _CODE_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_LITERAL = b"stack-i386-macho"


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _section(binary: Binary, suffix: str) -> dict[str, Any]:
    return next(section for section in binary.get_sections() if section["name"].endswith(suffix))


def _execute(text: bytes, string_data: bytes, entry_address: int) -> tuple[int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_DATA_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    code = bytearray(text)
    # Mach-O object relocations encode section-relative addresses. Apply the same
    # load address to the original and rewritten object for Unicorn execution.
    code[1:5] = _DATA_BASE.to_bytes(4, "little")
    emulator.mem_write(_CODE_BASE, bytes(code))
    emulator.mem_write(_DATA_BASE, string_data)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    emulator.mem_write(initial_esp, _RETURN_ADDRESS.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE + entry_address, _RETURN_ADDRESS, count=2000)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_stack_strings_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        string_section = _section(binary, "__cstring")
        text_address = text_section["vaddr"]
        text_start = text_section["paddr"]
        text_size = text_section["size"]
        string_address = string_section["vaddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = StackStringsPass(
            {
                "probability": 1.0,
                "max_strings": 1,
                "encoding": "xor_single",
                "interleave_junk": False,
                "seed": 20261206,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        reopened_text = reopened.read_bytes(text_address, text_size)
        reopened_string = reopened.read_bytes(string_address, len(_LITERAL) + 1)

    original_text = original[text_start : text_start + text_size]
    original_string = original[string_section["paddr"] : string_section["paddr"] + len(_LITERAL) + 1]
    baseline = _execute(original_text, original_string, text_address)
    transformed = _execute(reopened_text, reopened_string, text_address)
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    record = records[0] if records else {}
    metadata = record.get("metadata", {})
    site_offset = text_start + record.get("start_address", text_address) - text_address
    cave_offset = text_start + metadata.get("cave_address", text_address) - text_address
    string_offsets = set(range(string_section["paddr"], string_section["paddr"] + len(_LITERAL) + 1))
    site_offsets = set(range(site_offset, site_offset + 5))
    cave_offsets = set(range(cave_offset, cave_offset + metadata.get("cave_size", 0)))
    cave_start = metadata.get("cave_address", text_address) - text_address
    cave_end = cave_start + metadata.get("cave_size", 0)
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object remains reopenable": architecture == reopened_architecture == _ARCHITECTURE,
        "one StackStrings rewrite": result["mutations_applied"] == result["strings_transformed"] == 1
        and len(records) == 1
        and record.get("mutation_kind") == "stack_strings"
        and metadata.get("encoding") == "xor_single"
        and metadata.get("string_address") == string_address,
        "string bytes are no longer plaintext": _LITERAL not in mutated and reopened_string != _LITERAL + b"\x00",
        "mutation is confined to the string, call bridge, and cave": bool(changed_offsets & string_offsets)
        and bool(changed_offsets & site_offsets)
        and bool(changed_offsets & cave_offsets)
        and changed_offsets <= string_offsets | site_offsets | cave_offsets
        and reopened_text[cave_start:cave_end] != b"\x90" * metadata.get("cave_size", 0),
        "object layout remains stable": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated result, stack, and flags are preserved": baseline == transformed and baseline[0] == 1,
    }
    expect(
        all(checks.values()),
        {"checks": checks, "result": result, "records": records, "observables": (baseline, transformed)},
    )


@pytest.mark.integration
def test_macho_x86_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation_pass = StackStringsPass(
        {
            "probability": 0.0,
            "max_strings": 1,
            "encoding": "xor_single",
            "interleave_junk": False,
            "seed": 20261206,
        }
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        binary.r2.cmd(f"af @ {text_section['vaddr']}")
        binary._functions_cache = None
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_found"] >= 1 and result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O i386 pass recorded a rewrite")
    expect(target.read_bytes() == before, "probability-zero Mach-O i386 pass changed the full object")


@pytest.mark.integration
def test_macho_x86_stack_strings_rejects_unsupported_reference_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    mutation_pass = StackStringsPass(
        {
            "probability": 1.0,
            "max_strings": 1,
            "encoding": "xor_single",
            "interleave_junk": False,
            "seed": 20261206,
        }
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        binary.r2.cmd(f"af @ {text_section['vaddr']}")
        binary._functions_cache = None
        with (
            patch("r2morph.mutations.stack_strings._find_string_reference", return_value=None),
            patch.object(binary, "write_bytes", wraps=binary.write_bytes) as write_bytes,
        ):
            result = mutation_pass.apply(binary)
            binary.save()

    expect(result["strings_found"] >= 1 and result["strings_transformed"] == 0, result)
    expect(result["strings_skipped"] >= 1, result)
    expect(not mutation_pass.get_records(), "unsupported Mach-O i386 reference emitted a record")
    expect(write_bytes.call_count == 0, "unsupported Mach-O i386 reference attempted a write")
    expect(target.read_bytes() == before, "unsupported Mach-O i386 reference changed the object")


@pytest.mark.integration
def test_macho_x86_stack_strings_partial_write_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    write_attempted = False
    mutation_pass = StackStringsPass(
        {
            "probability": 1.0,
            "max_strings": 1,
            "encoding": "xor_single",
            "interleave_junk": False,
            "seed": 20261206,
        }
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        binary.r2.cmd(f"af @ {text_section['vaddr']}")
        binary._functions_cache = None
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal write_attempted
            previous = binary.read_bytes(address, len(data))
            if not write_attempted and data != previous:
                write_attempted = True
                expect(len(data) > 1, f"Mach-O i386 write cannot be split safely: {data!r}")
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        binary.write_bytes = partial_write  # type: ignore[method-assign]
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempted, {"message": "Mach-O i386 pass did not attempt a changed write", "result": result})
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a Mach-O i386 record")
    expect(target.read_bytes() == before, "partial-write rollback changed the full Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = StackStringsPass(
        {
            "probability": 1.0,
            "max_strings": 1,
            "encoding": "xor_single",
            "interleave_junk": False,
            "seed": 20261206,
        }
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        binary.r2.cmd(f"af @ {text_section['vaddr']}")
        binary._functions_cache = None
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, {"message": "Mach-O i386 rewrite bypassed configured validation", "result": result})
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained a Mach-O i386 record")
    expect(target.read_bytes() == before, "validation rejection changed the full Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_stack_strings_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        validations.append(record)
        raise RuntimeError("injected Mach-O i386 StackStrings validation error")

    mutation_pass = StackStringsPass(
        {
            "probability": 1.0,
            "max_strings": 1,
            "encoding": "xor_single",
            "interleave_junk": False,
            "seed": 20261206,
        }
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text_section = _section(binary, "__text")
        binary.r2.cmd(f"af @ {text_section['vaddr']}")
        binary._functions_cache = None
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations and result["strings_transformed"] == 0, {"validations": validations, "result": result})
    expect(not mutation_pass.get_records(), "validation exception retained a Mach-O i386 record")
    expect(target.read_bytes() == before, "validation exception changed the full Mach-O i386 object")
