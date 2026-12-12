"""Verify structural NOP mutation in a PE ARM64 preview fixture."""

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
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ALTERNATE_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.exe"
_ALTERNATE_FIXTURE_SHA256 = "45845673b9f5948083f3853b2e5e606e77dfc709e611d18721a74dba6db680db"
_ARM64_BITS = 64
_INSTRUCTION_BYTES = 4
_STALE_READ_INDEX = 2
_VERIFIED_READ_COUNT = 3
_EXPECTED_EXIT_CODE = 42
_FIXTURE_CASES = (
    pytest.param(_FIXTURE, _FIXTURE_SHA256, frozenset({"mov w3, w3"}), True, id="rdata-self-move"),
    pytest.param(
        _ALTERNATE_FIXTURE,
        _ALTERNATE_FIXTURE_SHA256,
        frozenset({"nop", "mov w4, w4", "mov w5, w5"}),
        False,
        id="nop-and-multiple-self-moves",
    ),
)


def _find_instruction(binary: Binary, disasm: str) -> tuple[dict[str, Any], dict[str, Any]]:
    for function in binary.get_functions():
        for instruction in binary.get_function_disasm(function["addr"]):
            if instruction.get("disasm", "").lower() == disasm:
                return function, instruction
    raise AssertionError(f"fixture does not contain {disasm!r}")


@pytest.mark.integration
@pytest.mark.parametrize(("fixture", "fixture_sha256", "expected_originals", "has_evidence_string"), _FIXTURE_CASES)
def test_pe_arm64_nop_insertion_mutates_code_and_preserves_image_structure(
    tmp_path: Path,
    fixture: Path,
    fixture_sha256: str,
    expected_originals: frozenset[str],
    has_evidence_string: bool,
) -> None:
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_mutations = [
            reopened.read_bytes(record.start_address, len(bytes.fromhex(record.mutated_bytes))) for record in records
        ]

    text_start = text["paddr"]
    text_end = text_start + text["size"]
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    recorded_offsets = {
        text_start + record.start_address - text["vaddr"] + index
        for record in records
        for index in range(len(bytes.fromhex(record.mutated_bytes)))
    }
    original_forms = {record.original_disasm.lower() for record in records}
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == fixture_sha256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "expected candidates rewritten": result["mutations_applied"] == len(expected_originals)
        and len(records) == len(expected_originals)
        and original_forms == expected_originals,
        "code changed": original[text_start:text_end] != mutated[text_start:text_end],
        "header and file size preserved": original[:text_start] == mutated[:text_start]
        and len(original) == len(mutated),
        "only recorded code bytes changed": changed_offsets == recorded_offsets
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "evidence string preserved": (b"pe-arm64-string-evidence\0" in mutated) is has_evidence_string,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "rewrites preserve instruction width": all(
            len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)) == _INSTRUCTION_BYTES
            for record in records
        ),
        "self-moves use flag-preserving equivalents": all(
            record.mutated_disasm == f"add {record.original_disasm.split()[-1]}, "
            f"{record.original_disasm.split()[-1]}, #0"
            for record in records
            if record.original_disasm.lower().startswith("mov ")
        ),
        "NOP uses a flag-preserving equivalent": all(
            record.mutated_disasm in {"mov x0, x0", "add x0, x0, #0", "orr x0, x0, #0"}
            for record in records
            if record.original_disasm.lower() == "nop"
        ),
        "rewritten bytes persisted": [value.hex() for value in persisted_mutations]
        == [record.mutated_bytes for record in records],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
@pytest.mark.parametrize(("fixture", "fixture_sha256", "_expected_originals", "_has_evidence_string"), _FIXTURE_CASES)
def test_pe_arm64_nop_insertion_zero_probability_is_a_noop(
    tmp_path: Path,
    fixture: Path,
    fixture_sha256: str,
    _expected_originals: frozenset[str],
    _has_evidence_string: bool,
) -> None:
    original = fixture.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == fixture_sha256)
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 0.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        result["mutations_applied"] == 0 and mutation_pass.get_records() == [] and target.read_bytes() == original,
        f"zero-probability PE ARM64 NOP pass modified the image: {result!r}",
    )


@pytest.mark.integration
def test_pe_arm64_nop_insertion_leaves_unsupported_branch_unchanged(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function, redundant = _find_instruction(binary, "mov w3, w3")
        branch = binary.assemble("br x3", function["addr"])
        expect(len(branch) == _INSTRUCTION_BYTES and branch != binary.read_bytes(redundant["addr"], _INSTRUCTION_BYTES))
        expect(binary.write_bytes(redundant["addr"], branch))

    before_pass = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        result["mutations_applied"] == 0 and mutation_pass.get_records() == [] and target.read_bytes() == before_pass,
        f"unsupported ARM64 branch instruction was rewritten: {result!r}",
    )


@pytest.mark.integration
def test_pe_arm64_nop_insertion_restores_partial_instruction_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        _, instruction = _find_instruction(binary, "mov w3, w3")
        address = instruction["addr"]
        real_write_bytes = binary.write_bytes
        partially_failed = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal partially_failed
            if write_address == address and not partially_failed:
                partially_failed = True
                expect(real_write_bytes(write_address, data[:2]))
                return False
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        partially_failed
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and target.read_bytes() == original_image,
        f"partial ARM64 instruction write was not restored: {result!r}",
    )


@pytest.mark.integration
def test_pe_arm64_nop_insertion_restores_after_failed_instruction_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        _, instruction = _find_instruction(binary, "mov w3, w3")
        address = instruction["addr"]
        original_instruction = binary.read_bytes(address, _INSTRUCTION_BYTES)
        real_read_bytes = binary.read_bytes
        target_instruction_reads = 0

        def stale_read_once(read_address: int, size: int) -> bytes:
            nonlocal target_instruction_reads
            actual = real_read_bytes(read_address, size)
            if read_address == address and size == _INSTRUCTION_BYTES:
                target_instruction_reads += 1
                if target_instruction_reads == _STALE_READ_INDEX:
                    return original_instruction
            return actual

        monkeypatch.setattr(binary, "read_bytes", stale_read_once)
        mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        target_instruction_reads >= _VERIFIED_READ_COUNT
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and target.read_bytes() == original_image,
        f"ARM64 instruction readback failure did not restore the original image: {result!r}",
    )


@pytest.mark.integration
def test_pe_arm64_nop_insertion_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, original_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "arm64-nop-validation-rejection")
    working_path = session.start(original_path)

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = NopInsertionPass({"max_nops_per_function": 1, "probability": 1.0, "seed": 1337})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    rejected_image = working_path.read_bytes()
    expect(result["mutations_applied"] == 0, f"rejected ARM64 NOP mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "rejected ARM64 NOP mutation retained a record")
    expect(rejected_image == original_image, "validator rejection did not restore the full PE image")
    expect(session.cleanup(), "ARM64 NOP validator-rejection session cleanup failed")


@pytest.mark.integration
def test_pe_arm64_nop_insertion_preserves_native_exit_code(
    tmp_path: Path,
) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")

    outcomes = {}
    for fixture_case in _FIXTURE_CASES:
        fixture, fixture_sha256, expected_originals, _ = fixture_case.values
        fixture_is_pinned = hashlib.sha256(fixture.read_bytes()).hexdigest() == fixture_sha256
        expect(fixture_is_pinned)
        # Execute only the hash-pinned repository fixture and its derived copy.
        original = subprocess.run([str(fixture)], capture_output=True, timeout=10, check=False)  # noqa: S603
        target = tmp_path / fixture.name
        shutil.copyfile(fixture, target)
        with Binary(target, writable=True) as binary:
            binary.analyze("aa")
            mutation_pass = NopInsertionPass({"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
            result = mutation_pass.apply(binary)
            records = mutation_pass.get_records()
        mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603
        outcomes[fixture.name] = {
            "mutations_applied": result["mutations_applied"],
            "expected_mutations": len(expected_originals),
            "original_forms_match": {record.original_disasm.lower() for record in records} == expected_originals,
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
            "stdout_matches": original.stdout == mutated.stdout,
            "stderr_matches": original.stderr == mutated.stderr,
        }

    expect(
        all(
            outcome["mutations_applied"] == outcome["expected_mutations"]
            and outcome["original_forms_match"]
            and outcome["original_exit_code"] == outcome["mutated_exit_code"] == _EXPECTED_EXIT_CODE
            and outcome["stdout_matches"]
            and outcome["stderr_matches"]
            for outcome in outcomes.values()
        ),
        outcomes,
    )
