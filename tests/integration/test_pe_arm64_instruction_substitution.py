"""Verify bounded PE ARM64 instruction-substitution preview behavior."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ARM64_BITS = 64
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
