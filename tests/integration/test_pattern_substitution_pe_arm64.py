"""Bounded PE32+ ARM64 evidence for the flag-neutral zero-move rewrite."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.exe"
_FIXTURE_SHA256 = "45845673b9f5948083f3853b2e5e606e77dfc709e611d18721a74dba6db680db"
_FUNCTION_ADDRESS = 0x1000
_PATCH_ADDRESS = _FUNCTION_ADDRESS + 4
_PAGE_SIZE = 0x1000
_INSTRUCTION_SIZE_BYTES = 4
_EXPECTED_RETURN_VALUE = 42


def _run_arm64_function(code: bytes, x4: int, x5: int) -> tuple[int, ...]:
    page = _FUNCTION_ADDRESS & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(_FUNCTION_ADDRESS, code)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X4, x4)
    emulator.reg_write(UC_ARM64_REG_X5, x5)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_FUNCTION_ADDRESS, stop, count=256)
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_SP,
            UC_ARM64_REG_X30,
            UC_ARM64_REG_NZCV,
            UC_ARM64_REG_PC,
        )
    )


def _prepare_arm64_pattern_fixture(tmp_path: Path) -> Path:
    source_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        replacement_input = binary.assemble("mov w5, wzr", _PATCH_ADDRESS)
        expect(architecture["format"] == "PE32+" and architecture["machine"] == "ARM64")
        expect(len(replacement_input) == _INSTRUCTION_SIZE_BYTES)
        expect(binary.write_bytes(_PATCH_ADDRESS, replacement_input))
    return target


def _entry_state(binary_path: Path) -> list[tuple[int, ...]]:
    with Binary(binary_path) as binary:
        binary.analyze("aa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        code = binary.read_bytes(int(function["addr"]), int(function["size"]))
    inputs = ((0, 0), (0x123456789ABCDEF0, 0xFEDCBA9876543210), (0xFFFFFFFFFFFFFFFF, 1))
    return [_run_arm64_function(code, x4, x5) for x4, x5 in inputs]


@pytest.mark.integration
def test_pe_arm64_pattern_substitution_rewrites_zero_move_and_preserves_state(tmp_path: Path) -> None:
    source_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    # Turn the fixture's single NOP into the exact instruction under test.
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        replacement_input = binary.assemble("mov w5, wzr", _PATCH_ADDRESS)
        expect(architecture["format"] == "PE32+" and architecture["machine"] == "ARM64")
        expect(len(replacement_input) == _INSTRUCTION_SIZE_BYTES)
        expect(binary.write_bytes(_PATCH_ADDRESS, replacement_input))

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        text_section = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text_section["paddr"])
        text_end = text_start + int(text_section["size"])
        function_file_start = text_start + address - int(text_section["vaddr"])
        function_file_end = function_file_start + size
        original = binary.read_bytes(address, size)
        inputs = ((0, 0), (0x123456789ABCDEF0, 0xFEDCBA9876543210), (0xFFFFFFFFFFFFFFFF, 1))
        before = [_run_arm64_function(original, x4, x5) for x4, x5 in inputs]

        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206}).apply(binary)
        mutated = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated, x4, x5) for x4, x5 in inputs]

    final_bytes = target.read_bytes()
    changed_offsets = {
        offset for offset, (old, new) in enumerate(zip(source_bytes, final_bytes, strict=False)) if old != new
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pass applied one real rewrite": result["mutations_applied"] == 1 and mutated != original,
        "rewrite stays within the function and .text": changed_offsets
        == set(range(function_file_start + _INSTRUCTION_SIZE_BYTES, function_file_start + 2 * _INSTRUCTION_SIZE_BYTES))
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "Unicorn observables match for three input states": after == before
        and all(state[0] == _EXPECTED_RETURN_VALUE and state[2] == 0 for state in after),
        "mutated image remains PE32+ ARM64": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})


@pytest.mark.integration
def test_pe_arm64_pattern_substitution_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    target = _prepare_arm64_pattern_fixture(tmp_path)
    original_image = target.read_bytes()
    before = _entry_state(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARM64 PatternSubstitution: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 PatternSubstitution records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARM64 image")
    expect(_entry_state(target) == before, "probability=0 changed PE ARM64 execution state")


@pytest.mark.integration
def test_pe_arm64_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _prepare_arm64_pattern_fixture(tmp_path)
    original_image = target.read_bytes()
    attempted: list[tuple[int, int]] = []
    before = _entry_state(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if key not in attempted:
                attempted.append(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(attempted, "PE ARM64 PatternSubstitution did not attempt a partial write")
    expect(result["mutations_applied"] == 0, f"partial PE ARM64 mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial PE ARM64 PatternSubstitution retained records")
    expect(target.read_bytes() == original_image, "partial PE ARM64 mutation changed the full image")
    expect(_entry_state(target) == before, "partial PE ARM64 mutation changed emulated execution state")


@pytest.mark.integration
def test_pe_arm64_pattern_substitution_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    source = _prepare_arm64_pattern_fixture(tmp_path)
    original_image = source.read_bytes()
    before = _entry_state(source)
    session = MorphSession(tmp_path / "pe-arm64-pattern-substitution-validation-rollback")
    working_path = session.start(source)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected PE ARM64 mutation was counted: {result!r}")
    expect(validation_calls, "PE ARM64 PatternSubstitution did not reach validation")
    expect(not mutation_pass.get_records(), "rejected PE ARM64 PatternSubstitution retained records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full PE ARM64 image")
    expect(_entry_state(working_path) == before, "validation rejection changed emulated execution state")
    expect(session.cleanup(), "PE ARM64 PatternSubstitution rollback session cleanup failed")
