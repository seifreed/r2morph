"""Verify structural NOP mutation in a PE ARM64 preview fixture."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "63c16e1ec7e69d4ae3b64d0e26539be6b7e480b5a95cd0cfc47236773985bec9"
_ARM64_BITS = 64


@pytest.mark.integration
def test_pe_arm64_nop_insertion_mutates_code_and_preserves_image_structure(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        result = NopInsertionPass({"max_nops_per_function": 2, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        instructions = reopened.get_function_disasm(0x1000)

    text_start = text["paddr"]
    text_end = text_start + text["size"]
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "one code mutation applied": result["mutations_applied"] == 1,
        "code changed": original[text_start:text_end] != mutated[text_start:text_end],
        "header and file size preserved": original[:text_start] == mutated[:text_start]
        and len(original) == len(mutated),
        "data string preserved": b"pe-arm64-string-evidence\0" in mutated,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "rewritten instruction is visible": instructions[0]["disasm"] == "mov w0, wzr",
    }
    expect(all(checks.values()), checks)
