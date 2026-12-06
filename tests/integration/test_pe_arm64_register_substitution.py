"""Verify bounded PE ARM64 register substitution preview behavior."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ARM64_BITS = 64
_EXPECTED_EXIT_CODE = 42


@pytest.mark.integration
def test_pe_arm64_register_substitution_mutates_code_and_preserves_image_structure(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutation = records[0] if records else None

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_mutation = (
            reopened.read_bytes(mutation.start_address, len(bytes.fromhex(mutation.mutated_bytes)))
            if mutation is not None
            else b""
        )

    text_start = text["paddr"]
    text_end = text_start + text["size"]
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "one register mutation applied": result["mutations_applied"] == 1,
        "code changed": original[text_start:text_end] != mutated[text_start:text_end],
        "header and file size preserved": original[:text_start] == mutated[:text_start]
        and len(original) == len(mutated),
        "data string preserved": b"pe-arm64-string-evidence\0" in mutated,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "caller-saved register rewritten": mutation is not None
        and mutation.original_disasm == "mov w3, w3"
        and mutation.mutated_disasm == "mov w12, w12",
        "rewritten bytes persisted": mutation is not None and persisted_mutation.hex() == mutation.mutated_bytes,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_register_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        ).apply(binary)

    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )
