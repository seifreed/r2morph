"""Bounded emulated evidence for Mach-O AArch64 opaque predicates."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm64_opaque_predicates"
_FIXTURE_SHA256 = "0ccc4fa5b3295f62786f02cb8f27c57e5f165287f5f43518381a511bc84919b9"
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_PREDICATE_CAVE_SIZE_BYTES = 24
_EXPECTED_MUTATION_COUNT = 2
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_INITIAL_NZCV = 0xA0000000


def _run_arm64_function(code: bytes, function_offset: int, x0: int, x16: int) -> tuple[int, ...]:
    page_size = 0x1000
    code_map_size = ((len(code) + page_size - 1) // page_size + 1) * page_size
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, page_size, UC_PROT_ALL)
    stop = _CODE_BASE + code_map_size - 4
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + page_size - 16)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, x0)
    emulator.reg_write(UC_ARM64_REG_X1, 0xFEDCBA9876543210)
    emulator.reg_write(UC_ARM64_REG_X16, x16)
    emulator.reg_write(UC_ARM64_REG_NZCV, _INITIAL_NZCV)
    emulator.emu_start(_CODE_BASE + function_offset, stop, count=256)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X16,
            UC_ARM64_REG_SP,
            UC_ARM64_REG_X30,
            UC_ARM64_REG_NZCV,
            UC_ARM64_REG_PC,
        )
    )


@pytest.mark.integration
def test_macho_arm64_opaque_predicates_preserve_emulated_observables(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        functions = {str(function["name"]): function for function in binary.get_functions()}
        main = functions["main"]
        live = functions["sym._live"]
        text = next(
            section for section in binary.get_sections() if str(section.get("name", "")).endswith("__TEXT.__text")
        )
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        inputs = ((0, 0x1234567890ABCDEF), (1, 0xDEADBEEF12345678), (0xFFFFFFFF, 0xFFFFFFFF00000001))
        before = {
            name: [_run_arm64_function(text_bytes, int(function["addr"]) - text_start, *values) for values in inputs]
            for name, function in (("main", main), ("live", live))
        }

        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, int(text["size"]))
        after = {
            name: [_run_arm64_function(mutated_text, int(function["addr"]) - text_start, *values) for values in inputs]
            for name, function in (("main", main), ("live", live))
        }
        support = mutation_pass.get_support()
        binary.save()

    final = target.read_bytes()
    changed_offsets = {offset for offset, (old, new) in enumerate(zip(source, final, strict=False)) if old != new}
    text_file_start = int(text["paddr"])
    changed_text_offsets = changed_offsets.intersection(range(text_file_start, text_file_start + int(text["size"])))
    expected_changed_offsets: set[int] = set()
    for record in records:
        patch_start = text_file_start + int(record["start_address"]) - text_start
        cave_start = text_file_start + int(record["metadata"]["cave_address"]) - text_start
        expected_changed_offsets.update(range(patch_start, patch_start + _ARM64_INSTRUCTION_SIZE_BYTES))
        expected_changed_offsets.update(range(cave_start, cave_start + _ARM64_PREDICATE_CAVE_SIZE_BYTES))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pinned little-endian Mach-O ARM64 fixture": hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256
        and architecture["format"] == "MACH064"
        and architecture["bits"] == _ARM64_BITS
        and architecture["endian"] == "little",
        "both true and false predicates were applied": result["mutations_applied"] == _EXPECTED_MUTATION_COUNT
        and {record["metadata"]["predicate_type"] for record in records} == {"always_true", "always_false"},
        "both functions received one fixed-width branch": {record["function_address"] for record in records}
        == {int(main["addr"]), int(live["addr"])}
        and all(len(bytes.fromhex(record["original_bytes"])) == _ARM64_INSTRUCTION_SIZE_BYTES for record in records)
        and all(
            record["mutated_bytes"]
            == OpaquePredicatePass._arm64_branch(
                int(record["metadata"]["cave_address"]), int(record["start_address"])
            ).hex()
            for record in records
        ),
        "writes remain inside __TEXT.__text and the allocated caves": changed_text_offsets == changed_offsets
        and changed_offsets.issubset(expected_changed_offsets)
        and all(
            any(
                source[offset] != final[offset]
                for offset in range(
                    text_file_start + int(record["start_address"]) - text_start,
                    text_file_start + int(record["start_address"]) - text_start + _ARM64_INSTRUCTION_SIZE_BYTES,
                )
            )
            and any(
                source[offset] != final[offset]
                for offset in range(
                    text_file_start + int(record["metadata"]["cave_address"]) - text_start,
                    text_file_start
                    + int(record["metadata"]["cave_address"])
                    - text_start
                    + _ARM64_PREDICATE_CAVE_SIZE_BYTES,
                )
            )
            for record in records
        ),
        "all tested registers, stack, link register, flags, and return values match": before == after,
        "Mach-O layout and architecture remain valid": len(source) == len(final)
        and reopened_architecture["format"] == "MACH064"
        and reopened_architecture["bits"] == _ARM64_BITS,
        "support declaration includes this target": support.supports("Mach-O", "arm64"),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_arm64_opaque_predicate_rejects_non_nop_entry_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = {str(function["name"]): function for function in binary.get_functions()}
        unsupported_entries = {int(functions[name]["addr"]) for name in ("main", "sym._live")}
        for entry in unsupported_entries:
            binary.write_bytes(entry, binary.assemble("mov w0, #7", entry))
        unsupported = target.read_bytes()
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == unsupported,
        {"result": result, "records": mutation_pass.get_records()},
    )


@pytest.mark.integration
def test_macho_arm64_opaque_predicates_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass(
            {"probability": 0.0, "max_predicates_per_function": 1, "seed": 20261206}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero Mach-O ARM64 opaque predicates changed the image")


@pytest.mark.integration
def test_macho_arm64_opaque_predicates_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    write_state: dict[str, Any] = {}
    rollback_targets: dict[int, bytes] = {}
    mutation_pass = OpaquePredicatePass(
        {"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206}
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_read, real_write = binary.read_bytes, binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = real_read(address, len(data))
            if address in rollback_targets and data == rollback_targets[address]:
                del rollback_targets[address]
                return real_write(address, data)
            if current != data:
                rollback_targets[address] = current
                if "size" not in write_state:
                    expect(len(data) > 1, "partial-write case needs a multi-byte predicate write")
                    write_state.update(address=address, size=len(data))
                    expect(real_write(address, data[:1]), "could not inject partial Mach-O ARM64 predicate write")
                    return False
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("size", 0) > 1, "opaque predicate insertion did not reach the injected partial write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial Mach-O ARM64 predicate write changed the full image")


@pytest.mark.integration
def test_macho_arm64_opaque_predicates_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    validations: list[dict[str, Any]] = []
    mutation_pass = OpaquePredicatePass(
        {"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O ARM64 opaque predicate insertion bypassed its validator")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the full Mach-O ARM64 image")


@pytest.mark.integration
def test_macho_arm64_opaque_predicates_validator_exception_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    mutation_pass = OpaquePredicatePass(
        {"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261206}
    )

    def fail_validation(_binary: Binary, _record: dict[str, Any]) -> Any:
        raise ValueError("injected Mach-O ARM64 opaque-predicate validator failure")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(ValueError, match="injected Mach-O ARM64 opaque-predicate validator failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained Mach-O ARM64 opaque-predicate records")
    expect(target.read_bytes() == original, "validator exception changed the full Mach-O ARM64 image")
