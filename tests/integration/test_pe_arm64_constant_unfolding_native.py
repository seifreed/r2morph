"""Native Windows ARM64 evidence for PE constant unfolding."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_RETURN_VALUES = (3, 17, 42, 73, 125)
_SEED = 20261213
_ENTRY = 0x1000
_INSTRUCTION_BYTES = 4


def _require_native_windows_arm64() -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")
    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")


def _copy_fixture(directory: Path, name: str = "constant_unfolding_arm64.exe") -> Path:
    target = directory / name
    shutil.copyfile(_FIXTURE, target)
    expect(PEHandler(target).fix_checksum(), "could not repair copied PE ARM64 fixture checksum")
    return target


def _mutate(target: Path) -> tuple[dict[str, int | float], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 2,
                "max_sequence_length": 10,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


def _run_native(target: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603


def _set_return_value(target: Path, value: int) -> None:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        instruction = binary.assemble(f"mov w0, {value}", _ENTRY)
        expect(
            instruction is not None and len(instruction) == _INSTRUCTION_BYTES,
            f"could not assemble return value {value}",
        )
        expect(binary.write_bytes(_ENTRY, instruction), f"could not set fixture return value to {value}")
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "patched PE fixture failed integrity checks")


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_preserves_native_results_across_values(tmp_path: Path) -> None:
    _require_native_windows_arm64()
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    observed: list[tuple[int, int, int]] = []
    for value in _RETURN_VALUES:
        target = _copy_fixture(tmp_path, f"constant_unfolding_arm64_{value}.exe")
        _set_return_value(target, value)
        original = _run_native(target)

        result, records = _mutate(target)
        handler = PEHandler(target)
        expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE ARM64 image is invalid")
        mutated = _run_native(target)

        expect(
            result["mutations_applied"] > 0
            and records
            and all(record.original_bytes != record.mutated_bytes for record in records)
            and original.returncode == mutated.returncode == value
            and original.stdout == mutated.stdout
            and original.stderr == mutated.stderr,
            {
                "value": value,
                "result": result,
                "original": (original.returncode, original.stdout, original.stderr),
                "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
            },
        )
        observed.append((value, original.returncode, mutated.returncode))

    expect(observed == [(value, value, value) for value in _RETURN_VALUES], observed)


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    target = _copy_fixture(tmp_path)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = ConstantUnfoldingPass({"probability": 0.0, "seed": _SEED}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied a PE ARM64 mutation: {result!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed bytes in the PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _copy_fixture(tmp_path)
    original_image = target.read_bytes()
    write_state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                write_state["address"] = address
                expect(original_write(address, data[:1]), "could not inject the partial PE ARM64 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ConstantUnfoldingPass(
            {"probability": 1.0, "max_unfolds_per_function": 1, "max_sequence_length": 10, "seed": 0}
        )
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not reach a constant-unfold write")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial write was recorded: {result!r}",
    )
    expect(target.read_bytes() == original_image, "partial-write rollback did not restore the full PE ARM64 image")
    expect(PEHandler(target).validate_integrity()[0], "partial-write rollback left the PE ARM64 image invalid")


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _copy_fixture(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = ConstantUnfoldingPass(
            {"probability": 1.0, "max_unfolds_per_function": 2, "max_sequence_length": 10, "seed": 0}
        )
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)

    expect(validations, "validator did not inspect any constant-unfold candidate")
    expect(result["mutations_applied"] == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection left a mutation record")
    expect(target.read_bytes() == original_image, "validator rejection did not restore the full PE ARM64 image")
    expect(PEHandler(target).validate_integrity()[0], "validator rollback left the PE ARM64 image invalid")
