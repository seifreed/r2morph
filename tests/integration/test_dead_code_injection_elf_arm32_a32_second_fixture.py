"""Bounded ELF ARM32/A32 evidence for an independently generated DCI fixture."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.session import MorphSession
from tests.integration.test_elf_arm32_native import (
    _arm32_compute_address,
    _arm32_compute_states,
    _require_arm32_qemu_runner,
    _restrict_to_arm32_compute,
)
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "dead_code_injection_elf_arm32_a32_second.S"
_CONFIG = {
    "probability": 1.0,
    "max_injections_per_function": 1,
    "min_padding_size": 16,
    "code_complexity": "medium",
    "seed": 2147,
}
_EXPECTED = (42, "", "")


def _build_fixture(tmp_path: Path) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        pytest.skip("ELF ARM32/A32 fixture requires arm-linux-gnueabihf-gcc")
    output = tmp_path / "dci_arm32_a32_second"
    result = run_command(
        [compiler, "-marm", "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", output, _FIXTURE],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(result.returncode == 0, f"failed to build independent ELF ARM32/A32 fixture: {result.stderr}")
    return output


def _new_pass(probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass({**_CONFIG, "probability": probability})


def _functions(binary: Binary) -> list[dict[str, Any]]:
    matches = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")]
    expect(len(matches) == 1, f"expected one compute function, found {matches!r}")
    return matches


def _run(path: Path):
    return run_command(["qemu-arm", path], check=False, capture_output=True, text=True, timeout=30)


@pytest.mark.integration
def test_elf_arm32_a32_dci_second_fixture_preserves_full_compute_state(tmp_path: Path) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_states = _arm32_compute_states(binary_path)
    original_execution = _run(binary_path)
    mutation_pass = _new_pass()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated_execution = _run(binary_path)
    mutated_states = _arm32_compute_states(binary_path)
    expect(result["mutations_applied"] == 1, f"independent A32 fixture produced no DCI mutation: {result!r}")
    expect(records and records[0].mutation_kind == "dead_code_injection", "DCI mutation record is missing")
    expect(records[0].function_address == _arm32_compute_address(binary_path), "mutation targeted another function")
    expect(binary_path.read_bytes() != original_image, "successful DCI did not change the fixture image")
    expect(mutated_states == original_states, "A32 DCI changed full compute register/flag/stack state")
    expect(
        (original_execution.returncode, original_execution.stdout, original_execution.stderr)
        == (mutated_execution.returncode, mutated_execution.stdout, mutated_execution.stderr)
        == _EXPECTED,
        "A32 DCI changed executable output",
    )


@pytest.mark.integration
def test_elf_arm32_a32_dci_second_fixture_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_states = _arm32_compute_states(binary_path)
    mutation_pass = _new_pass(probability=0.0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied DCI: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained DCI records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF image")
    expect(_arm32_compute_states(binary_path) == original_states, "probability=0 changed A32 compute state")


@pytest.mark.integration
def test_elf_arm32_a32_dci_second_fixture_rejects_referenced_padding_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        compute = _functions(binary)[0]
        _restrict_to_arm32_compute(binary, monkeypatch)
        real_cmdj = binary.r2.cmdj
        queried: list[str] = []

        def referenced_padding(command: str) -> Any:
            queried.append(command)
            if command.startswith("axtj @ "):
                return [{"from": int(compute["addr"])}]
            return real_cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", referenced_padding)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(any(command.startswith("axtj @ ") for command in queried), "fixture did not check interior references")
    expect(result["mutations_applied"] == 0, f"referenced A32 padding was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "rejected referenced padding retained DCI records")
    expect(binary_path.read_bytes() == original_image, "rejected referenced padding changed the ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_dci_second_fixture_partial_write_restores_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    source_path = _build_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original_states = _arm32_compute_states(source_path)
    session = MorphSession(tmp_path / "dci-arm32-a32-partial-write")
    binary_path = session.start(source_path)
    mutation_pass = _new_pass()
    failed_write: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_arm32_compute(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            old = binary.read_bytes(address, len(data))
            if not failed_write and data != old:
                expect(len(data) > 1, "A32 DCI candidate is too small for a partial-write check")
                replacement = bytes([data[0] ^ 0xFF])
                expect(real_write(address, replacement), "could not inject partial A32 write")
                failed_write.append(address)
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass.bind_runtime(session=session, checkpoint_per_mutation=True)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_write, "A32 DCI did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial A32 DCI write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial A32 write retained DCI records")
    expect(binary_path.read_bytes() == original_image, "partial A32 write rollback changed the complete ELF image")
    expect(_arm32_compute_states(binary_path) == original_states, "partial A32 write rollback changed compute state")
    expect(session.cleanup(), "partial-write session cleanup failed")


@pytest.mark.integration
def test_elf_arm32_a32_dci_second_fixture_validator_rejection_restores_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    source_path = _build_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original_states = _arm32_compute_states(source_path)
    session = MorphSession(tmp_path / "dci-arm32-a32-validator-rejection")
    binary_path = session.start(source_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_arm32_compute(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "A32 DCI did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected A32 DCI was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained A32 DCI records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the complete ELF image")
    expect(_arm32_compute_states(binary_path) == original_states, "validator rejection changed compute state")
    expect(session.cleanup(), "validator-rejection session cleanup failed")
