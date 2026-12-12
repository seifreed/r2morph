"""Native Windows x86-64 execution evidence for PE NOP insertion."""

from __future__ import annotations

import platform
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.integration.test_nop_insertion_pe_real import (
    _build_pe_x86_64_nop_fixture,
    _pe_code_file_offsets,
    _pe_toolchain,
    _run_pe,
)
from tests.utils.assertions import expect

_EXPECTED_EXIT_CODE = 0
_ORIGINAL_INSTRUCTION = bytes.fromhex("4d89d2")
_NOP_INSTRUCTION = bytes.fromhex("909090")


def _require_native_windows_x64() -> str:
    if platform.system() != "Windows":
        pytest.skip("native PE x86-64 NOP evidence requires Windows x64")
    if platform.machine().lower() not in {"amd64", "x86_64"}:
        pytest.skip(f"native PE x86-64 NOP evidence requires Windows x64; found {platform.machine()}")
    compiler, runtime = _pe_toolchain()
    expect(runtime is None, "native Windows PE tests must run without Wine")
    return compiler


def _run_native(path: Path) -> tuple[int, bytes, bytes]:
    result = _run_pe(path, runtime=None)
    return result.returncode, result.stdout, result.stderr


def _build_fixture(tmp_path: Path, optimization: str) -> Path:
    return _build_pe_x86_64_nop_fixture(tmp_path, _require_native_windows_x64(), optimization)


@pytest.mark.integration
@pytest.mark.parametrize("optimization", ["0", "2"])
def test_native_pe_x86_64_nop_preserves_execution_and_exact_recorded_write(tmp_path: Path, optimization: str) -> None:
    binary_path = _build_fixture(tmp_path, optimization)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    original_image = binary_path.read_bytes()
    original_observables = _run_native(binary_path)
    expect(original_observables[0] == _EXPECTED_EXIT_CODE, f"original PE failed: {original_observables!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.transform")
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = [record for record in mutation_pass.get_records() if record.function_address == target["addr"]]
        binary.save()

    mutated_image = binary_path.read_bytes()
    expect(result["mutations_applied"] == len(records) == 1, f"expected one NOP write: {result!r}, {records!r}")
    record = records[0]
    record_offset = int(
        next(
            section["paddr"] + record.start_address - section["vaddr"]
            for section in sections
            if section["vaddr"] <= record.start_address and record.end_address < section["vaddr"] + section["vsize"]
        )
    )
    expect(
        record.original_disasm == "mov r10, r10"
        and record.mutated_disasm == "nop x3"
        and bytes.fromhex(record.original_bytes) == _ORIGINAL_INSTRUCTION
        and bytes.fromhex(record.mutated_bytes) == _NOP_INSTRUCTION
        and original_image[record_offset : record_offset + len(_ORIGINAL_INSTRUCTION)] == _ORIGINAL_INSTRUCTION
        and mutated_image[record_offset : record_offset + len(_NOP_INSTRUCTION)] == _NOP_INSTRUCTION
        and {
            index
            for index, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
            if before != after
        }
        == _pe_code_file_offsets(records, sections),
        f"native PE mutation did not match its exact byte record: {record!r}",
    )
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated_observables = _run_native(binary_path)
    expect(
        mutated_observables == original_observables,
        f"native PE NOP changed process observables: {original_observables!r} -> {mutated_observables!r}",
    )


@pytest.mark.integration
def test_native_pe_x86_64_nop_probability_zero_is_a_byte_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path, "2")
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    original_image = binary_path.read_bytes()
    original_observables = _run_native(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = NopInsertionPass(
            {"probability": 0.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"probability=0 applied native PE NOPs: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE image")
    expect(handler.validate_integrity()[0], "probability=0 damaged PE integrity")
    expect(_run_native(binary_path) == original_observables, "probability=0 changed native process observables")


@pytest.mark.integration
def test_native_pe_x86_64_nop_validation_rejection_restores_and_executes_original_image(tmp_path: Path) -> None:
    original_path = _build_fixture(tmp_path, "2")
    handler = PEHandler(original_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    original_image = original_path.read_bytes()
    original_observables = _run_native(original_path)
    session = MorphSession(tmp_path / "native-pe-x86-64-nop-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = NopInsertionPass(
        {"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
    )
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

    expect(
        result["mutations_applied"] == 0
        and len(validation_calls) == 1
        and not mutation_pass.get_records()
        and working_path.read_bytes() == original_image,
        f"validation rejection did not restore the full PE image: {result!r}, {validation_calls!r}",
    )
    expect(PEHandler(working_path).validate_integrity()[0], "rollback PE integrity check failed")
    expect(_run_native(working_path) == original_observables, "validation rollback changed native execution")
    expect(session.cleanup(), "native PE x86-64 rollback session cleanup failed")


@pytest.mark.integration
@pytest.mark.parametrize("report_success", [False, True], ids=["write-false", "write-true"])
def test_native_pe_x86_64_nop_partial_write_failure_restores_and_executes_original_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_success: bool
) -> None:
    binary_path = _build_fixture(tmp_path, "2")
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    original_image = binary_path.read_bytes()
    original_observables = _run_native(binary_path)
    attempted: set[int] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.transform")
        candidates = {
            int(instruction["addr"])
            for instruction in binary.get_function_disasm(target["addr"])
            if instruction.get("bytes", "").lower() == _ORIGINAL_INSTRUCTION.hex()
        }
        expect(len(candidates) == 1, f"expected one native PE x86-64 NOP candidate: {candidates!r}")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in candidates and address not in attempted and data == _NOP_INSTRUCTION:
                attempted.add(address)
                expect(real_write_bytes(address, data[:1]))
                return report_success
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        attempted == candidates
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and binary_path.read_bytes() == original_image,
        f"partial write was not fully rolled back: {result!r}, {attempted=}",
    )
    expect(handler.validate_integrity()[0], "partial-write rollback damaged PE integrity")
    expect(_run_native(binary_path) == original_observables, "partial-write rollback changed native execution")
