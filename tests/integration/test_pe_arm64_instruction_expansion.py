"""Verify bounded PE ARM64 instruction-expansion preview behavior."""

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
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_instruction_expansion.exe"
_FIXTURE_SHA256 = "7f72249fb44d5a2f1de141a0a2390eb19b354bf6711e5d68c5fc1c4e2fe8a4b9"
_ARM64_BITS = 64
_INSTRUCTION_BYTES = 4
_EXPECTED_INSTRUCTION_COUNT = 5
_EXPECTED_EXIT_CODE = 42
_ORIGINAL_INSTRUCTION = bytes.fromhex("63781f53")
_EXPANDED_INSTRUCTION = bytes.fromhex("6300030b")


def _apply_preview(target: Path) -> tuple[dict[str, int], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 1.0,
                "max_expansions_per_function": 20,
                "max_expansion_size": 4,
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm64_instruction_expansion_rewrites_one_equivalent_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        entry = int(text["vaddr"])
        instructions = binary.get_function_disasm(entry)
        original_instruction = binary.read_bytes(entry + 8, 4)

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    file_offset = text["paddr"] + entry + 8 - text["vaddr"]
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    expected_changed_offsets = {
        file_offset + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_INSTRUCTION, _EXPANDED_INSTRUCTION, strict=True))
        if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_instruction = reopened.read_bytes(entry + 8, 4)
        disassembly = reopened.get_function_disasm(entry)

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "minimum function shape": len(instructions) == _EXPECTED_INSTRUCTION_COUNT
        and [instruction["disasm"] for instruction in instructions]
        == ["mov w0, 0x2a", "mov w3, 1", "lsl w3, w3, 1", "mov w4, w4", "ret"],
        "exactly one distinct instruction mutation": result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_disasm == "lsl w3, w3, 1"
        and records[0].mutated_disasm == "add w3, w3, w3"
        and records[0].original_bytes == _ORIGINAL_INSTRUCTION.hex()
        and records[0].mutated_bytes == _EXPANDED_INSTRUCTION.hex(),
        "equivalent fixed-width encoding": original_instruction == _ORIGINAL_INSTRUCTION
        and rewritten_instruction == _EXPANDED_INSTRUCTION
        and len(original_instruction) == len(rewritten_instruction) == _INSTRUCTION_BYTES
        and result["size_increase_bytes"] == 0,
        "only bytes within the LSL instruction changed": changed_offsets == expected_changed_offsets,
        "image size and header preserved": len(original) == len(mutated)
        and original[: text["paddr"]] == mutated[: text["paddr"]],
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64"
        and disassembly[2]["disasm"] == "add w3, w3, w3",
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_instruction_expansion_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    result, records = _apply_preview(target)
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes != records[0].mutated_bytes
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )


@pytest.mark.integration
def test_pe_arm64_instruction_expansion_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 0.0,
                "max_expansions_per_function": 20,
                "max_expansion_size": 4,
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
    expect(result["mutations_applied"] == 0, f"probability=0 expanded PE ARM64 instructions: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 expansion records")
    expect(target.read_bytes() == original, "probability=0 changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_instruction_expansion_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "pe-arm64-expansion-validation-rejection")
    target = session.start(_FIXTURE)
    validations: list[dict[str, Any]] = []
    mutation_pass = InstructionExpansionPass(
        {
            "probability": 1.0,
            "max_expansions_per_function": 20,
            "max_expansion_size": 4,
            "seed": 1337,
        }
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
    expect(validations, "PE ARM64 instruction expansion did not reach validation")
    expect(result["mutations_applied"] == 0, f"rejected PE ARM64 expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained PE ARM64 expansion records")
    expect(target.read_bytes() == original, "validation rejection changed the full PE ARM64 image")
    expect(session.cleanup(), "PE ARM64 expansion validation session cleanup failed")


@pytest.mark.integration
def test_pe_arm64_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_state: dict[str, Any] = {}
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        real_write = binary.write_bytes
        function = binary.get_functions()[0]
        candidate_addresses = {
            instruction["addr"]
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower().startswith("lsl w3, w3")
        }
        expect(candidate_addresses, "PE ARM64 expansion fixture has no pinned LSL candidate")

        def partial_write(address: int, data: bytes) -> bool:
            if address in candidate_addresses and not write_state:
                write_state.update(address=address, data=bytes(data))
                expect(real_write(address, data[:2]), "could not inject partial PE ARM64 expansion write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = InstructionExpansionPass(
            {
                "probability": 1.0,
                "max_expansions_per_function": 20,
                "max_expansion_size": 4,
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
    expect(write_state, "PE ARM64 expansion did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial PE ARM64 expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 expansion records")
    expect(target.read_bytes() == original, "partial write changed the full PE ARM64 image")
