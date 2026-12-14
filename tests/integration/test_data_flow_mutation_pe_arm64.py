"""Bounded PE ARM64 evidence for data-flow register substitutions."""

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
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ARM64_BITS = 64
_EXPECTED_RETURN_VALUE = 42
_PAGE_SIZE = 0x1000


def _configured_pass(probability: float = 1.0) -> DataFlowMutationPass:
    return DataFlowMutationPass({"probability": probability, "max_mutations_per_function": 1, "seed": 20261206})


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes, int, int, list[tuple[int, int, int, int, int]]]:
    original_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        code = binary.read_bytes(address, size)
    states = [_run_arm64_function(code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
    return target, original_bytes, address, size, states


def _read_target_code(target: Path) -> tuple[int, bytes]:
    with Binary(target) as binary:
        binary.analyze("aa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        return address, binary.read_bytes(address, size)


def _run_arm64_function(code: bytes, address: int, value: int) -> tuple[int, int, int, int, int]:
    page = address & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(address, stop, count=256)
    return (
        emulator.reg_read(UC_ARM64_REG_X0),
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
        emulator.reg_read(UC_ARM64_REG_PC),
    )


@pytest.mark.integration
def test_pe_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics(tmp_path: Path) -> None:
    original_bytes = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_file_start = int(text["paddr"])
        text_file_end = text_file_start + int(text["size"])
        function_file_start = text_file_start + address - int(text["vaddr"])
        function_file_end = function_file_start + size
        original_code = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]

    mutated_bytes = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original_bytes, mutated_bytes, strict=False))
        if before_byte != after_byte
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "target is ARM64 PE32+": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "a real data-flow mutation was applied": result["mutations_applied"] > 0 and mutated_code != original_code,
        "changed file bytes stay in the target function and .text": bool(changed_offsets)
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_file_start <= offset < text_file_end for offset in changed_offsets),
        "Unicorn observables match for three input states": after == before
        and all(state[0] == _EXPECTED_RETURN_VALUE for state in after),
        "mutated PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "before": before, "after": after})


@pytest.mark.integration
def test_pe_arm64_data_flow_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, original_bytes, address, _size, before = _copy_fixture(tmp_path)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARM64 data-flow mutations: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 data-flow mutation records")
    expect(target.read_bytes() == original_bytes, "probability=0 changed the complete PE ARM64 image")
    restored_address, restored_code = _read_target_code(target)
    expect(restored_address == address, "probability=0 changed the PE ARM64 target address")
    after = [_run_arm64_function(restored_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
    expect(after == before, "probability=0 changed PE ARM64 Unicorn observables")


@pytest.mark.integration
def test_pe_arm64_data_flow_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target, original_bytes, address, size, before = _copy_fixture(tmp_path)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                first_changed = next(
                    index for index, pair in enumerate(zip(old, data, strict=True)) if pair[0] != pair[1]
                )
                prefix_length = first_changed + 1
                expect(prefix_length < len(data), "PE ARM64 DFM instruction has no partial-write range")
                expect(real_write(write_address, data[:prefix_length]), "could not inject partial PE ARM64 DFM write")
                partial_writes.append((write_address, bytes(data)))
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)

    expect(partial_writes, "PE ARM64 DFM did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial-write PE ARM64 DFM mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 DFM records")
    expect(target.read_bytes() == original_bytes, "partial-write rollback changed the complete PE ARM64 image")
    restored_address, restored_code = _read_target_code(target)
    expect(
        restored_address == address and len(restored_code) == size,
        "partial-write rollback changed the PE ARM64 target",
    )
    after = [_run_arm64_function(restored_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
    expect(after == before, "partial-write rollback changed PE ARM64 Unicorn observables")


@pytest.mark.integration
def test_pe_arm64_data_flow_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path, original_bytes, address, size, before = _copy_fixture(tmp_path)
    session = MorphSession(tmp_path / "pe-arm64-data-flow-validation-rejection")
    target = session.start(original_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        target_address = int(function["addr"])
        expect(target_address == address, "PE ARM64 DFM target changed unexpectedly")
        result = mutation_pass.apply(binary)

    expect(validations, "PE ARM64 DFM did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validation-rejected PE ARM64 DFM was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained PE ARM64 DFM records")
    expect(target.read_bytes() == original_bytes, "validation rejection changed the complete PE ARM64 image")
    restored_address, restored_code = _read_target_code(target)
    expect(
        restored_address == address and len(restored_code) == size,
        "validation rejection changed the PE ARM64 target",
    )
    after = [_run_arm64_function(restored_code, address, value) for value in (0, 1, 0x123456789ABCDEF0)]
    expect(after == before, "validation rejection changed PE ARM64 Unicorn observables")
    expect(session.cleanup(), "PE ARM64 DFM validation-rejection session cleanup failed")
