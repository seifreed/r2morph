"""Verify bounded PE ARM64 dead-code replacement on a pinned NOP fixture."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.s"
_FIXTURE_SHA256 = "45845673b9f5948083f3853b2e5e606e77dfc709e611d18721a74dba6db680db"
_ARM64_BITS = 64
_FUNCTION_BYTES = 20
_FUNCTION_INSTRUCTIONS = 5
_INSTRUCTION_BYTES = 4
_ORIGINAL_NOP = bytes.fromhex("1f2003d5")
_EXPECTED_SELF_MOVE = bytes.fromhex("eb030baa")
_EXPECTED_EXIT_CODE = 42


def _apply_preview(target: Path) -> tuple[dict[str, Any], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": _INSTRUCTION_BYTES,
                "code_complexity": "medium",
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm64_dead_code_injection_replaces_only_pinned_nop_padding(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        entry = int(text["vaddr"])
        instructions = binary.get_function_disasm(entry)
        original_padding = binary.read_bytes(entry + 4, _INSTRUCTION_BYTES)

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    padding_file_offset = text["paddr"] + entry + 4 - text["vaddr"]

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_padding = reopened.read_bytes(entry + 4, _INSTRUCTION_BYTES)
        rewritten_instructions = reopened.get_function_disasm(entry)

    checks = {
        "source fixture present": _FIXTURE_SOURCE.is_file(),
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "fixture contains one 20-byte function and one NOP": len(instructions) == _FUNCTION_INSTRUCTIONS
        and sum(instruction["size"] for instruction in instructions) == _FUNCTION_BYTES
        and instructions[1]["disasm"] == "nop"
        and instructions[1]["size"] == _INSTRUCTION_BYTES
        and instructions[-1]["disasm"] == "ret",
        "one distinct NOP replacement recorded": result["injection_points_found"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes == _ORIGINAL_NOP.hex()
        and records[0].mutated_bytes == _EXPECTED_SELF_MOVE.hex(),
        "replacement is one fixed-width self-MOV": original_padding == _ORIGINAL_NOP
        and rewritten_padding == _EXPECTED_SELF_MOVE
        and len(rewritten_padding) == _INSTRUCTION_BYTES
        and rewritten_instructions[1]["disasm"] == "mov x11, x11",
        "only the padding instruction changed": changed_offsets
        == set(range(padding_file_offset, padding_file_offset + _INSTRUCTION_BYTES)),
        "image size and header preserved": len(original) == len(mutated)
        and original[: text["paddr"]] == mutated[: text["paddr"]],
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_dead_code_injection_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    result, records = _apply_preview(target)
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes == _ORIGINAL_NOP.hex()
        and records[0].mutated_bytes == _EXPECTED_SELF_MOVE.hex()
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )
