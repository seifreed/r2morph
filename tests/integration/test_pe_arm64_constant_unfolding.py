"""Verify bounded PE ARM64 constant-unfolding preview behavior."""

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
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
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


def _apply_preview(target: Path) -> tuple[dict[str, int | float], list[Any]]:
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": _EXPECTED_MUTATIONS,
                "max_sequence_length": 10,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        return result, mutation_pass.get_records()


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_mutates_constants_and_preserves_image_structure(tmp_path: Path) -> None:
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

    result, records = _apply_preview(target)
    mutated = target.read_bytes()
    file_offsets = {address: text["paddr"] + address - text["vaddr"] for address in expected_rewrites}
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        rewritten_bytes = {address: reopened.read_bytes(address, 4) for address in expected_rewrites}

    expected_changed_offsets = {offset + byte_index for offset in file_offsets.values() for byte_index in range(4)}
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "exactly two counted mutations changed bytes": len(records) == _EXPECTED_MUTATIONS
        and all(record.original_bytes != record.mutated_bytes for record in records),
        "two constant instructions changed to equivalent ORR-immediates": result["mutations_applied"]
        == _EXPECTED_MUTATIONS
        and all(
            original_instructions[address] == before and rewritten_bytes[address] == after
            for address, (before, after) in expected_rewrites.items()
        )
        and all(original_instructions[address] != rewritten_bytes[address] for address in expected_rewrites),
        "only the two fixed-width instructions changed": changed_offsets == expected_changed_offsets,
        "unfolding did not grow the image": result["size_increase"] == 0 and len(original) == len(mutated),
        "unrelated fixture content preserved": b"pe-arm64-string-evidence\0" in mutated,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_constant_unfolding_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    result, records = _apply_preview(target)

    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        len(records) == _EXPECTED_MUTATIONS
        and all(record.original_bytes != record.mutated_bytes for record in records)
        and result["mutations_applied"] == _EXPECTED_MUTATIONS
        and result["size_increase"] == 0
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )
