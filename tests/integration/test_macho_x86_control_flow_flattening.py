"""Object-only behavioral evidence for control-flow flattening on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_control_flow_flattening.o"
_FIXTURE_SHA256 = "522ed3ede88d1895c4d8a247e07aa64a7bb7db8c2e05e7700a4af45ad3472663"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_EXPECTED_EAX = 42


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _cff_pass(probability: float = 1.0) -> ControlFlowFlatteningPass:
    return ControlFlowFlatteningPass(
        {
            "max_functions_to_flatten": 1,
            "min_blocks_required": 3,
            "opaque_predicate_density": 4,
            "probability": probability,
            "seed": 7,
        }
    )


def _analyze_entry_function(binary: Binary) -> None:
    binary.analyze("aaa")
    binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
    binary._functions_cache = None


def _execute_function(code: bytes) -> tuple[int, int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    return_address = _CODE_BASE + len(code)
    initial_esp = _STACK_TOP - 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_control_flow_flattening_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = ControlFlowFlatteningPass(
            {
                "max_functions_to_flatten": 1,
                "min_blocks_required": 3,
                "opaque_predicate_density": 4,
                "probability": 1.0,
                "seed": 7,
            }
        )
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
        function_code = reopened.read_bytes(text_address + _ENTRY_ADDRESS, entry_function["size"])
        disassembly = reopened.r2.cmdj(f"pdj {entry_function['size']} @ 0x{_ENTRY_ADDRESS:x}")

    file_offset = text_start + _ENTRY_ADDRESS - text_address
    original_code = original[file_offset : file_offset + entry_function["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_range = set(range(file_offset, file_offset + entry_function["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual CFF mutation": result["mutations_applied"] > 0
        and result["functions_mutated"] == 1
        and len(records) == 1,
        "Mach-O section layout and file size preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "writes limited to function bytes": bool(changed_offsets) and changed_offsets <= function_file_range,
        "NOP cave transformed": original_code[5:13] != function_code[5:13],
        "reopened code decodes as instructions": bool(disassembly) and len(functions) == 1,
        "Unicorn observables preserved": _execute_function(original_code) == _execute_function(function_code)
        and _execute_function(function_code)[0] == _EXPECTED_EAX,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_x86_control_flow_flattening_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = _cff_pass(probability=0.0)

    with Binary(target, writable=True) as binary:
        _analyze_entry_function(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 flattened Mach-O i386 code: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O i386 CFF records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    attempted_writes: set[tuple[int, int]] = set()
    original_ranges: dict[tuple[int, int], bytes] = {}

    with Binary(target, writable=True) as binary:
        _analyze_entry_function(binary)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted_writes:
                original_ranges[key] = binary.read_bytes(address, len(data))
                attempted_writes.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            if data == original_ranges.get(key):
                return bool(write_bytes(address, data))
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _cff_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted_writes, "Mach-O i386 CFF did not exercise a partial write")
    expect(result["mutations_applied"] == 0, f"partial Mach-O i386 CFF write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O i386 CFF write retained records")
    expect(target.read_bytes() == original, "partial Mach-O i386 CFF write changed the full image")


@pytest.mark.integration
def test_macho_x86_control_flow_flattening_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, original_path)
    original = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-cff-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = _cff_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        _analyze_entry_function(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected Mach-O i386 CFF was counted: {result!r}")
    expect(validation_calls, "Mach-O i386 CFF did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained Mach-O i386 CFF records")
    expect(working_path.read_bytes() == original, "validation rejection changed the full Mach-O i386 image")
