"""Verify bounded PE ARM64 instruction-substitution preview behavior."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE = 4
_PARTIAL_WRITE_LENGTH = 2
_EXPECTED_MUTATIONS = 2
_EXPECTED_EXIT_CODE = 42
_EXPECTED_REWRITE_OFFSETS = {
    4: (bytes.fromhex("21008052"), bytes.fromhex("e1030032")),
    8: (bytes.fromhex("42008052"), bytes.fromhex("e2031f32")),
}


def _apply_preview(target: Path) -> dict[str, int]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        return InstructionSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "force_different": True, "seed": 1337}
        ).apply(binary)


def _assert_optional_native_execution_parity(original_path: Path, candidate_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        return

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    original = subprocess.run([str(original_path)], capture_output=True, timeout=10, check=False)  # noqa: S603
    candidate = subprocess.run([str(candidate_path)], capture_output=True, timeout=10, check=False)  # noqa: S603
    expect(
        original.returncode == candidate.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == candidate.stdout
        and original.stderr == candidate.stderr,
        {
            "original_path": original_path.name,
            "candidate_path": candidate_path.name,
            "original": (original.returncode, original.stdout, original.stderr),
            "candidate": (candidate.returncode, candidate.stdout, candidate.stderr),
        },
    )


@pytest.mark.integration
def test_pe_arm64_instruction_substitution_mutates_code_and_preserves_image_structure(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        entry = int(text["vaddr"])
        expected_rewrites = {entry + offset: values for offset, values in _EXPECTED_REWRITE_OFFSETS.items()}
        original_instructions = {address: binary.read_bytes(address, 4) for address in expected_rewrites}

    result = _apply_preview(target)
    mutated = target.read_bytes()

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_bytes = {address: reopened.read_bytes(address, 4) for address in expected_rewrites}

    text_start = text["paddr"]
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "exactly two equivalent MOV aliases rewritten": result["mutations_applied"] == _EXPECTED_MUTATIONS
        and all(rewritten_bytes[address] == expected[1] for address, expected in expected_rewrites.items()),
        "original immediate instructions matched": all(
            original_instructions[address] == expected[0] for address, expected in expected_rewrites.items()
        ),
        "text section changed": original[text_start : text_start + text["size"]]
        != mutated[text_start : text_start + text["size"]],
        "header and file size preserved": original[:text_start] == mutated[:text_start]
        and len(original) == len(mutated),
        "unrelated fixture content preserved": b"pe-arm64-string-evidence\0" in mutated,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "rewritten instructions persist": all(
            rewritten_bytes[address] == expected[1] for address, expected in expected_rewrites.items()
        ),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_instruction_substitution_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionSubstitutionPass(
            {"probability": 0.0, "max_substitutions_per_function": 20, "force_different": True, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied a mutation: {result!r}")
    expect(not records, "probability=0 retained mutation records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE image")
    _assert_optional_native_execution_parity(_FIXTURE, target)


@pytest.mark.integration
def test_pe_arm64_instruction_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    session = MorphSession(tmp_path / "instruction-substitution-rollback")
    working_path = session.start(target)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionSubstitutionPass(
        {"probability": 1.0, "max_substitutions_per_function": 20, "force_different": True, "seed": 1337}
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
        binary.analyze("aa")
        result = mutation_pass.apply(binary)

    expect(
        result["mutations_applied"] == 0 and validation_calls,
        f"validator rejection did not reject any ARM64 substitutions: {result!r}, calls={len(validation_calls)}",
    )
    expect(not mutation_pass.get_records(), "validator rejection retained ARM64 mutation records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the complete PE image")
    _assert_optional_native_execution_parity(_FIXTURE, working_path)
    expect(session.cleanup(), "instruction-substitution session cleanup failed")


@pytest.mark.integration
def test_pe_arm64_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        function_address = int(entry.get("offset", entry.get("addr", 0)))
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        candidate_address = int(text["vaddr"]) + min(_EXPECTED_REWRITE_OFFSETS)
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(function_address)
            if instruction.get("addr") == candidate_address
        )
        monkeypatch.setattr(binary, "get_functions", lambda: [entry])
        monkeypatch.setattr(binary, "get_function_disasm", lambda _address: [candidate])
        original_write = binary.write_bytes

        def partial_first_write(address: int, data: bytes) -> bool:
            if not writes:
                before = binary.read_bytes(address, len(data))
                writes.append((address, bytes(data)))
                expect(
                    len(data) == _ARM64_INSTRUCTION_SIZE,
                    f"expected one AArch64 instruction write: {data.hex()}",
                )
                expect(data != before, "failure injection was reached without a changed instruction")
                partial_length = _PARTIAL_WRITE_LENGTH
                expect(
                    original_write(address, data[:partial_length]),
                    "could not persist the partial AArch64 instruction",
                )
                expect(
                    binary.read_bytes(address, partial_length) == data[:partial_length]
                    and data[:partial_length] != before[:partial_length],
                    "failure injection did not leave changed instruction bytes",
                )
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_first_write)
        mutation_pass = InstructionSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "force_different": True, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(len(writes) == 1, "ARM64 instruction substitution did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"failed partial write was counted: {result!r}")
    expect(not records, "failed partial write retained mutation records")
    expect(target.read_bytes() == original_image, "partial instruction write did not restore the full PE image")
    _assert_optional_native_execution_parity(_FIXTURE, target)


@pytest.mark.integration
def test_pe_arm64_instruction_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    result = _apply_preview(target)

    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == _EXPECTED_MUTATIONS
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )
