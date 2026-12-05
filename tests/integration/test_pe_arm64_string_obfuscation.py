"""Verify bounded PE ARM64 string-data mutation with a real PE image."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_PE_ARM64_MACHINE = 0xAA64
_PE_ARMNT_MACHINE = 0x1C4
_EXPECTED_EXIT_CODE = 42
_PE_ARM64_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_PE_ARMNT_SHA256 = "3005792a3bf86e72b51cf5d62b980510d48042cbd63562f59a7056f3223ecb3b"
_FIXTURE_CASES = {
    "pe_arm64_string_obfuscation.exe": {
        "target_string": b"pe-arm64-string-evidence",
        "machine": _PE_ARM64_MACHINE,
        "architecture": ("arm", 64, "PE32+"),
        "radare_machine": "ARM64",
        "sha256": _PE_ARM64_SHA256,
    },
    "pe_arm32_string_obfuscation.exe": {
        "target_string": b"pe-arm32-string-evidence",
        "machine": _PE_ARMNT_MACHINE,
        "architecture": ("arm", 16, "PE32"),
        "radare_machine": "unknown",
        "sha256": _PE_ARMNT_SHA256,
    },
}


def _assert_pe_string_obfuscation(tmp_path: Path, fixture_name: str) -> None:
    fixture_case = _FIXTURE_CASES[fixture_name]
    fixture = _FIXTURE.with_name(fixture_name)
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    header_before = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        text_start = text["paddr"]
        text_before = original[text_start : text_start + text["size"]]
        result = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100}).apply(
            binary
        )

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == fixture_case["sha256"],
        "PE machine": header_before["machine"] == fixture_case["machine"],
        "target architecture": (
            architecture["arch"],
            architecture["bits"],
            architecture["format"],
        )
        == fixture_case["architecture"],
        "one string mutated": result["mutations_applied"] == 1,
        "string removed": fixture_case["target_string"] in original and fixture_case["target_string"] not in mutated,
        "file size preserved": len(mutated) == len(original),
        "code section preserved": text_after == text_before,
        "PE header preserved": read_pe_header(target) == header_before,
        "reopened machine": reopened_architecture["machine"] == fixture_case["radare_machine"],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_string_obfuscation_mutates_only_unreferenced_data(tmp_path: Path) -> None:
    _assert_pe_string_obfuscation(tmp_path, "pe_arm64_string_obfuscation.exe")


@pytest.mark.integration
def test_pe_arm32_string_obfuscation_mutates_only_unreferenced_data(tmp_path: Path) -> None:
    _assert_pe_string_obfuscation(tmp_path, "pe_arm32_string_obfuscation.exe")


@pytest.mark.integration
def test_pe_arm64_string_obfuscation_preserves_native_exit_code(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _PE_ARM64_SHA256)
    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
    mutated_image = target.read_bytes()
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and _FIXTURE_CASES["pe_arm64_string_obfuscation.exe"]["target_string"] not in mutated_image
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr,
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )
