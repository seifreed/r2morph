"""Object-only behavioral evidence for BlockReordering on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDI, UC_X86_REG_EFLAGS, UC_X86_REG_EIP, UC_X86_REG_ESP

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.session import MorphSession
from tests.integration.macho_x86_emulator import independent_eflags_states
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_block_reordering.o"
_FIXTURE_SHA256 = "8c79f51ac10f2a50157a6e909e0b2f252dfa6d7cf39443b57eba4748eb37e906"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_ENTRY_ADDRESS = 0x100
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_STACK_TOP = _STACK_BASE + 0x800
_OBSERVED_FLAGS = 0x8D5
_EXPECTED_REORDERED_BLOCKS = 4
_EXPECTED_DISASSEMBLY_INSTRUCTIONS = 8


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(
    code: bytes, *, eax: int = 0, edi: int = 0, eflags: int = 0x202
) -> tuple[int, int, int, int, int, bytes]:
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
    emulator.reg_write(UC_X86_REG_EAX, eax)
    emulator.reg_write(UC_X86_REG_EDI, edi)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, eflags)
    emulator.emu_start(_CODE_BASE, return_address, count=128)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_EDI),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
        emulator.reg_read(UC_X86_REG_EIP),
        bytes(emulator.mem_read(initial_esp - 8, 12)),
    )


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
    binary._functions_cache = None
    functions = [function for function in binary.get_functions() if function["addr"] == _ENTRY_ADDRESS]
    expect(len(functions) == 1, f"expected one bounded Mach-O i386 function, got {functions!r}")
    return text, functions[0]


def _new_pass(probability: float = 1.0) -> BlockReorderingPass:
    return BlockReorderingPass({"probability": probability, "max_functions": 1, "seed": 0})


@pytest.mark.integration
def test_macho_x86_block_reordering_preserves_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # The object symbol starts at 0x100; define the whole function explicitly for radare2.
        binary.r2.cmd(f"af @ {_ENTRY_ADDRESS}")
        binary._functions_cache = None
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 0})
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
        disassembly = reopened.r2.cmdj(f"pdj {_EXPECTED_DISASSEMBLY_INSTRUCTIONS} @ 0x{_ENTRY_ADDRESS:x}")

    file_offset = text_start + _ENTRY_ADDRESS - text_address
    original_code = original[file_offset : file_offset + entry_function["size"]]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    function_file_range = set(range(file_offset, file_offset + entry_function["size"]))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object reopened": architecture == reopened_architecture == _ARCHITECTURE,
        "actual four-block reorder": result["functions_mutated"] == 1
        and result["total_blocks_reordered"] == _EXPECTED_REORDERED_BLOCKS
        and result["functions_processed"] == 1
        and len(records) == 1,
        "Mach-O section layout preserved": text["paddr"] == reopened_text["paddr"]
        and text["size"] == reopened_text["size"]
        and len(original) == len(mutated)
        and original[:28] == mutated[:28],
        "only function bytes changed": bool(changed_offsets) and changed_offsets <= function_file_range,
        "reopened code decodes as instructions": len(disassembly) >= _EXPECTED_DISASSEMBLY_INSTRUCTIONS
        and bool(function_code)
        and len(functions) == 1,
        "Unicorn observables preserved across 256 initial register/flag states": all(
            _execute_function(original_code, eax=eax, edi=edi, eflags=flags)
            == _execute_function(function_code, eax=eax, edi=edi, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for edi in (0, 1, 0x80000000, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        )
        and _execute_function(function_code)[:2] == (0, 0),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_x86_block_reordering_probability_zero_is_full_image_noop(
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

    expect(result["mutations_applied"] == 0, f"probability=0 reordered Mach-O i386 blocks: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained block-reordering records")
    expect(not writes, f"probability=0 attempted Mach-O i386 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    write_attempts: list[tuple[int, int]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "fixture did not issue a multi-byte block write")
                expect(write_bytes(address, data[: len(data) // 2]), "could not inject partial Mach-O i386 write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O i386 fixture did not attempt a block-reordering write")
    expect(result["mutations_applied"] == 0, f"partial block reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained block-reordering records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_block_reordering_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    session = MorphSession(tmp_path / "macho-x86-block-reordering-validation")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validations: list[dict[str, Any]] = []
    validation_images: list[bytes] = []
    mutation_pass = _new_pass()

    with Binary(working_path, writable=True) as binary:
        _text, function = _prepare_function(binary)
        original_function = binary.read_bytes(function["addr"], function["size"])
        binary.get_functions = lambda: [function]

        def reject_mutation(candidate_binary: Binary, record: dict[str, Any]) -> Any:
            validations.append(record)
            validation_images.append(candidate_binary.read_bytes(function["addr"], function["size"]))
            return SimpleNamespace(passed=False)

        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=reject_mutation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O i386 block reordering did not reach validator rejection")
    expect(any(image != original_function for image in validation_images), "validator did not inspect reordered bytes")
    expect(result["mutations_applied"] == 0, f"rejected block reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained block-reordering records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the complete Mach-O i386 object")
    expect(session.cleanup(), "Mach-O i386 block-reordering validation cleanup failed")
