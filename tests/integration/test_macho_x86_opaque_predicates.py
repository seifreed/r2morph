"""Object-only evidence for OpaquePredicates on Mach-O i386."""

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
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_opaque_predicates.o"
_FIXTURE_SHA256 = "ef41e789f64ef8d943617d9ee7b0602d7cf75f2398b8e1468603ed1eb1588c10"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are defined by the final ADD.
_SEED = 20261204
_CAVE_WINDOW_SIZE = 64
_FUNCTION_CODE_SIZE = 24
_NEAR_JUMP_OPCODE = 0xE9
_ZERO_PATH_RESULT = 207
_NONZERO_PATH_RESULT = 107


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, ecx: int) -> tuple[int, int, int]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x2000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code) + 4
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, _INITIAL_EFLAGS)
    emulator.emu_start(_CODE_BASE, return_address, count=64)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
    )


@pytest.mark.integration
def test_macho_x86_opaque_predicates_preserve_emulated_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover object-file functions consistently.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    expect(
        result["mutations_applied"] == 1 and result["functions_mutated"] == 1 and len(functions) == len(records) == 1,
        {"result": result, "functions": functions, "records": records},
    )
    record = records[0]
    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aaa")
        reopened_architecture = _architecture(reopened)
        patched_bytes = reopened.read_bytes(record["start_address"], len(bytes.fromhex(record["mutated_bytes"])))
        cave_bytes = reopened.read_bytes(record["metadata"]["cave_address"], _CAVE_WINDOW_SIZE)

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    patch_offset = text_start + record["start_address"] - text_address
    patch_size = len(bytes.fromhex(record["mutated_bytes"]))
    cave_offset = text_start + record["metadata"]["cave_address"] - text_address
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    changed_cave_offsets = changed_offsets - set(range(patch_offset, patch_offset + patch_size))
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic opaque predicate": record["metadata"]["predicate_type"] == "always_false",
        "trampoline and code-cave payload reopened": patched_bytes == bytes.fromhex(record["mutated_bytes"])
        and patched_bytes[0] == _NEAR_JUMP_OPCODE
        and cave_bytes.startswith(bytes.fromhex("31c985c97502eb0190"))
        and cave_bytes[9:14] == bytes.fromhex("b864000000")
        and cave_bytes[14] == _NEAR_JUMP_OPCODE,
        "only the relocated block and nearby executable cave changed": bool(changed_offsets)
        and changed_offsets
        <= set(range(patch_offset, patch_offset + patch_size))
        | set(range(cave_offset, cave_offset + _CAVE_WINDOW_SIZE))
        and bool(changed_cave_offsets),
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated branch, result, stack, and flags preserved": all(
            _execute_function(original_code, ecx) == _execute_function(mutated_code, ecx) for ecx in (0, 1, 0xFFFFFFFF)
        )
        and _execute_function(mutated_code, 0)[0] == _ZERO_PATH_RESULT
        and _execute_function(mutated_code, 1)[0] == _NONZERO_PATH_RESULT,
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "changed_offsets": sorted(changed_offsets),
            "cave_bytes": cave_bytes.hex(),
        },
    )


@pytest.mark.integration
def test_macho_x86_opaque_predicates_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained opaque-predicate records")
    expect(not write_attempts, f"probability-zero run attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == original, "probability-zero run changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_x86_opaque_predicates_rejects_missing_executable_cave_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    content = bytearray(_FIXTURE.read_bytes())
    with Binary(_FIXTURE) as source:
        source.analyze("aaa")
        text = next(section for section in source.get_sections() if section["name"].endswith("__text"))
    cave_file_offset = int(text["paddr"]) + _FUNCTION_CODE_SIZE
    content[cave_file_offset : int(text["paddr"]) + int(text["size"])] = bytes(
        [0xCC] * (int(text["size"]) - _FUNCTION_CODE_SIZE)
    )
    target.write_bytes(content)
    unsafe_input = target.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "missing-cave rejection retained opaque-predicate records")
    expect(not write_attempts, f"missing-cave rejection attempted writes: {write_attempts!r}")
    expect(target.read_bytes() == unsafe_input, "missing-cave rejection changed the Mach-O object")


@pytest.mark.integration
def test_macho_x86_opaque_predicates_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    first_forward_write: list[int] = []
    partial_write: list[int] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = int(text["vaddr"])
        original_text = binary.read_bytes(text_start, int(text["size"]))
        binary.r2.cmd(f"af @ {text_start}")
        binary._functions_cache = None
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            offset = address - text_start
            original_bytes = original_text[offset : offset + len(data)]
            current = binary.read_bytes(address, len(data))
            if data not in (current, original_bytes):
                if not first_forward_write:
                    first_forward_write.append(address)
                    return real_write(address, data)
                partial_write.append(address)
                expect(len(data) > 1, "expected a multi-byte opaque-predicate patch")
                expect(real_write(address, data[:1]), "could not inject a partial opaque-predicate write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(first_forward_write and partial_write, "fixture did not reach both transaction write ranges")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained opaque-predicate records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O object")
    original_code = original_image[int(text["paddr"]) : int(text["paddr"]) + int(text["size"])]
    restored_code = target.read_bytes()[int(text["paddr"]) : int(text["paddr"]) + int(text["size"])]
    expect(_execute_function(restored_code, 0) == _execute_function(original_code, 0))
    expect(_execute_function(restored_code, 1) == _execute_function(original_code, 1))


@pytest.mark.integration
def test_macho_x86_opaque_predicates_validator_rejection_restores_full_object(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    validation_calls: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": _SEED})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "opaque predicate did not reach the rejecting validator")
    expect(
        all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls),
        "validator did not inspect changed entry bytes",
    )
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained opaque-predicate records")
    expect(target.read_bytes() == original, "validator rejection changed the complete Mach-O object")
