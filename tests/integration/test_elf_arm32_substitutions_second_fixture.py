"""Independent ELF ARM32/A32 fixture evidence for substitution passes."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.session import MorphSession
from tests.integration.test_elf_arm32_native import (
    _arm32_abi_observables,
    _arm32_compute_states,
    _require_arm32_qemu_runner,
    _restrict_to_arm32_compute,
)
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "elf_arm32_a32_substitutions_second.S"
_PROFILES = ("instruction-substitution", "register-substitution")
_EXPECTED_EXECUTION = (42, "", "")


def _build_fixture(tmp_path: Path) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        pytest.skip("ELF ARM32/A32 substitution fixture requires arm-linux-gnueabihf-gcc")
    output = tmp_path / "substitutions_arm32_a32_second"
    result = run_command(
        [compiler, "-marm", "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", output, _FIXTURE],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(result.returncode == 0, f"failed to build independent ELF ARM32/A32 fixture: {result.stderr}")
    return output


def _new_pass(profile: str, probability: float = 1.0):
    if profile == "instruction-substitution":
        return InstructionSubstitutionPass(
            config={
                "max_substitutions_per_function": 2,
                "probability": probability,
                "force_different": True,
                "seed": 1337,
            }
        )
    if profile == "register-substitution":
        return RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": probability, "seed": 1337}
        )
    raise ValueError(f"unsupported ARM32 substitution profile: {profile}")


def _run(path: Path):
    return run_command(["qemu-arm", path], check=False, capture_output=True, text=True, timeout=30)


def _restrict(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    functions = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")]
    expect(len(functions) == 1, f"expected one compute function, found {functions!r}")
    _restrict_to_arm32_compute(binary, monkeypatch)
    return functions[0]


@pytest.mark.integration
@pytest.mark.parametrize("profile", _PROFILES, ids=_PROFILES)
def test_elf_arm32_a32_substitution_second_fixture_preserves_execution_and_state(
    profile: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_states = _arm32_compute_states(binary_path)
    original_execution = _run(binary_path)
    mutation_pass = _new_pass(profile)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        compute = _restrict(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated_states = _arm32_compute_states(binary_path)
    mutated_execution = _run(binary_path)
    expect(result["mutations_applied"] > 0, f"independent A32 {profile} fixture produced no mutation: {result!r}")
    expect(records, f"independent A32 {profile} mutation record is missing")
    expect(
        any(record.function_address == int(compute["addr"]) for record in records),
        f"A32 {profile} mutation targeted another function",
    )
    expect(binary_path.read_bytes() != original_image, f"successful A32 {profile} did not change the image")
    if profile == "instruction-substitution":
        expect(mutated_states == original_states, "A32 instruction substitution changed full compute state")
    else:
        expect(
            _arm32_abi_observables(mutated_states) == _arm32_abi_observables(original_states),
            "A32 register substitution changed return, callee-saved, stack, or flag state",
        )
    expect(
        (original_execution.returncode, original_execution.stdout, original_execution.stderr)
        == (mutated_execution.returncode, mutated_execution.stdout, mutated_execution.stderr)
        == _EXPECTED_EXECUTION,
        f"A32 {profile} changed emulated execution",
    )


@pytest.mark.integration
@pytest.mark.parametrize("profile", _PROFILES, ids=_PROFILES)
def test_elf_arm32_a32_substitution_second_fixture_probability_zero_is_full_image_noop(
    profile: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_states = _arm32_compute_states(binary_path)
    mutation_pass = _new_pass(profile, probability=0.0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied A32 {profile}: {result!r}")
    expect(not mutation_pass.get_records(), f"probability=0 retained A32 {profile} records")
    expect(binary_path.read_bytes() == original_image, f"probability=0 changed the complete A32 {profile} image")
    expect(_arm32_compute_states(binary_path) == original_states, f"probability=0 changed A32 {profile} state")


@pytest.mark.integration
@pytest.mark.parametrize("profile", _PROFILES, ids=_PROFILES)
def test_elf_arm32_a32_substitution_second_fixture_partial_write_restores_image(
    profile: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    source_path = _build_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original_states = _arm32_compute_states(source_path)
    session = MorphSession(tmp_path / f"{profile}-partial-write")
    binary_path = session.start(source_path)
    mutation_pass = _new_pass(profile)
    failed_write: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            old = binary.read_bytes(address, len(data))
            if not failed_write and data != old:
                expect(len(data) > 1, f"A32 {profile} candidate is too small for partial-write validation")
                changed_prefix = bytearray(data[:1])
                if bytes(changed_prefix) == old[:1]:
                    changed_prefix[0] ^= 0xFF
                expect(
                    bytes(changed_prefix) != old[:1],
                    f"could not construct a changed partial A32 {profile} prefix",
                )
                expect(real_write(address, bytes(changed_prefix)), f"could not inject partial A32 {profile} write")
                expect(
                    binary.read_bytes(address, len(changed_prefix)) != old[: len(changed_prefix)],
                    f"injected partial A32 {profile} write did not change original bytes",
                )
                failed_write.append(address)
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass.bind_runtime(session=session, checkpoint_per_mutation=True)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_write, f"A32 {profile} did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial A32 {profile} write was counted: {result!r}")
    expect(not mutation_pass.get_records(), f"partial A32 {profile} write retained mutation records")
    expect(binary_path.read_bytes() == original_image, f"partial A32 {profile} rollback changed the ELF image")
    expect(_arm32_compute_states(binary_path) == original_states, f"partial A32 {profile} rollback changed state")
    expect(session.cleanup(), f"A32 {profile} partial-write session cleanup failed")


@pytest.mark.integration
@pytest.mark.parametrize("profile", _PROFILES, ids=_PROFILES)
def test_elf_arm32_a32_substitution_second_fixture_validation_rejection_restores_image(
    profile: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    source_path = _build_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original_states = _arm32_compute_states(source_path)
    session = MorphSession(tmp_path / f"{profile}-validator-rejection")
    binary_path = session.start(source_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass(profile)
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
        _restrict(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, f"A32 {profile} did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected A32 {profile} was counted: {result!r}")
    expect(not mutation_pass.get_records(), f"validator rejection retained A32 {profile} records")
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed A32 {profile} ELF image")
    expect(_arm32_compute_states(binary_path) == original_states, f"validator rejection changed A32 {profile} state")
    expect(session.cleanup(), f"A32 {profile} validator-rejection session cleanup failed")
