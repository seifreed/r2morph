"""Object-only behavioral evidence for CodeMobility on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_code_mobility.o"
_FIXTURE_SHA256 = "643f5fa6667cec2b2dc8602036277811595fcc00fcf0f78d52269a813c225ff9"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, entry_offset: int, flags: int = 0x2) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_write(_STACK_BASE, bytes(range(256)) * 16)
    for register, value in (
        (UC_X86_REG_EAX, 0x11111111),
        (UC_X86_REG_EBX, 0x22222222),
        (UC_X86_REG_ECX, 0x33333333),
        (UC_X86_REG_EDX, 0x44444444),
        (UC_X86_REG_ESI, 0x55555555),
        (UC_X86_REG_EDI, 0x66666666),
        (UC_X86_REG_EBP, 0x77777777),
    ):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_X86_REG_EFLAGS, flags | 0x2)
    return_address = _CODE_BASE + len(code)
    initial_esp = _STACK_TOP - 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE + entry_offset, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_EBX),
        emulator.reg_read(UC_X86_REG_ECX),
        emulator.reg_read(UC_X86_REG_EDX),
        emulator.reg_read(UC_X86_REG_ESI),
        emulator.reg_read(UC_X86_REG_EDI),
        emulator.reg_read(UC_X86_REG_EBP),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
        bytes(emulator.mem_read(_STACK_BASE, 0x1000)),
    )


@pytest.mark.integration
def test_macho_x86_code_mobility_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        architecture = _architecture(binary)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_text = next(section for section in reopened.get_sections() if section["name"].endswith("__text"))
        reopened_architecture = _architecture(reopened)
        reopened.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        reopened._functions_cache = None
        functions = reopened.get_functions()
        entry_function = next(function for function in functions if function["addr"] == _ENTRY_ADDRESS)
        code = reopened.read_bytes(text_address, text["size"])
        disassembly = reopened.r2.cmdj(f"pdj {entry_function['size']} @ 0x{_ENTRY_ADDRESS:x}")

    file_range = set(range(text_start, text_start + text["size"]))
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_offset = text_start + _ENTRY_ADDRESS - text_address
    entry_file_range = set(range(function_file_offset, function_file_offset + entry_function["size"]))
    original_code = original[text_start : text_start + text["size"]]
    mutated_observables = _execute_function(code, _ENTRY_ADDRESS - text_address)
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual code block moved": result["blocks_moved"] == 1 and len(records) == 1,
        "section layout and object header preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "writes remain inside executable section": bool(changed_offsets) and changed_offsets <= file_range,
        "entry trampoline and out-of-function cave both changed": bool(changed_offsets & entry_file_range)
        and bool(changed_offsets - entry_file_range)
        and code != original_code,
        "reopened entry decodes": bool(disassembly),
        "Unicorn observables preserved": all(
            _execute_function(original_code, _ENTRY_ADDRESS - text_address, flags)
            == _execute_function(code, _ENTRY_ADDRESS - text_address, flags)
            for flags in (0x2, 0x43, 0x12, 0x42, 0x82, 0x802, 0x8D7)
        )
        and (mutated_observables[0], mutated_observables[5]) == (7, 4),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_x86_code_mobility_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        writes: list[tuple[int, bytes]] = []
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = CodeMobilityPass({"probability": 0.0, "max_blocks": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)

    expect(result["blocks_moved"] == 0, result)
    expect(not writes, f"probability=0 attempted Mach-O x86 writes: {writes!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained CodeMobility mutation records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O x86 object")


@pytest.mark.integration
def test_macho_x86_code_mobility_rejects_non_relocatable_instruction_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        get_function_disasm = binary.get_function_disasm

        def inject_non_relocatable_call(address: int) -> list[dict[str, Any]]:
            instructions = get_function_disasm(address)
            if instructions and address == _ENTRY_ADDRESS:
                instructions[0] = {**instructions[0], "type": "call", "disasm": "call 0x200"}
            return instructions

        writes: list[tuple[int, bytes]] = []
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "get_function_disasm", inject_non_relocatable_call)
        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)

    expect(result["blocks_moved"] == 0, result)
    expect(not writes, f"non-relocatable call candidate attempted Mach-O x86 writes: {writes!r}")
    expect(not mutation_pass.get_records(), "rejected Mach-O x86 call candidate retained a mutation record")
    expect(target.read_bytes() == original, "non-relocatable candidate changed the Mach-O x86 object")


@pytest.mark.integration
def test_macho_x86_code_mobility_partial_entry_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    original_code = original_image[0x100 : 0x100 + 9]
    writes: list[tuple[int, bytes]] = []
    cave_originals: dict[int, bytes] = {}
    partial_write_applied = False

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        write_bytes = binary.write_bytes

        def inject_partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_applied
            writes.append((address, data))
            if address != _ENTRY_ADDRESS:
                cave_originals.setdefault(
                    int(text["paddr"]) + address - int(text["vaddr"]),
                    binary.read_bytes(address, len(data)),
                )
            if address == _ENTRY_ADDRESS and data != original_code and not partial_write_applied:
                partial_write_applied = write_bytes(address, data[:4])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_entry_write)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)

    restored_ranges = all(
        target.read_bytes()[offset : offset + len(original)] == original for offset, original in cave_originals.items()
    )
    expect(partial_write_applied, f"entry trampoline was not partially written: {writes!r}")
    expect(result["blocks_moved"] == 0, result)
    expect(not mutation_pass.get_records(), "failed CodeMobility relocation retained a mutation record")
    expect(restored_ranges, "partial entry write rollback did not restore the full cave range")
    expect(target.read_bytes() == original_image, "partial entry write rollback changed the complete Mach-O object")


@pytest.mark.integration
@pytest.mark.parametrize("validation_mode", ("reject", "raise"), ids=("reject", "raise"))
def test_macho_x86_code_mobility_validation_failure_restores_full_object(tmp_path: Path, validation_mode: str) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    baselines: list[int] = []
    records: list[dict[str, Any]] = []

    def capture_structural_baseline(_binary: Binary, address: int) -> dict[str, Any]:
        baselines.append(address)
        return {"address": address}

    def validate_mutation(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        records.append(record)
        if validation_mode == "raise":
            raise RuntimeError("injected validation failure")
        return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 20261206})
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=capture_structural_baseline,
            validate_mutation=validate_mutation,
        )

        if validation_mode == "raise":
            with pytest.raises(RuntimeError, match="injected validation failure"):
                mutation_pass.apply(binary)
        else:
            result = mutation_pass.apply(binary)
            expect(result["blocks_moved"] == 0, result)

    expect(len(baselines) == len(records) == 1, {"baselines": baselines, "records": records})
    expect(records[0]["metadata"]["structural_baseline"] == {"address": _ENTRY_ADDRESS}, records[0])
    expect(not mutation_pass.get_records(), "rejected Mach-O x86 relocation retained a mutation record")
    expect(target.read_bytes() == original_image, "validation failure changed the complete Mach-O x86 object")
