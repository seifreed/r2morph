"""Verify structural string mutation in 32-bit Mach-O object fixtures."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_CASES = {
    "macho_x86_string_obfuscation.o": {
        "target_string": b"macho-x86-string-evidence",
        "architecture": ("x86", 32, "MACH0", "386"),
        "sha256": "0d27ae6398521d8cca8a67491db49660744320c95a2edfe513f00c73f3ed6b7e",
    },
    "macho_arm32_string_obfuscation.o": {
        "target_string": b"macho-arm32-string-evidence",
        "architecture": ("arm", 32, "MACH0", "v7"),
        "sha256": "c7241d69d7dae5652031e105ae410976918d1f41ec04be0606b7c292c1bd5485",
    },
}


def _assert_macho_object_string_mutation(tmp_path: Path, fixture_name: str) -> None:
    case = _CASES[fixture_name]
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_before = original[text_start : text_start + text["size"]]
        result = StringObfuscationPass({"probability": 1.0, "encoding": "xor"}).apply(binary)

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    target_offset = original.find(case["target_string"])
    encoded_string = mutated[target_offset : target_offset + len(case["target_string"])]
    xor_key = case["target_string"][0] ^ encoded_string[0]
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    actual_architecture = (
        architecture["arch"],
        architecture["bits"],
        architecture["format"],
        architecture["machine"],
    )
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == case["sha256"],
        "32-bit Mach-O target": actual_architecture == case["architecture"],
        "one unreferenced string mutated": result["mutations_applied"] == 1
        and case["target_string"] in original
        and case["target_string"] not in mutated,
        "XOR-encoded bytes round-trip to the original string": xor_key != 0
        and bytes(byte ^ xor_key for byte in encoded_string) == case["target_string"],
        "string terminator preserved": mutated[target_offset + len(case["target_string"])] == 0,
        "file size preserved": len(mutated) == len(original),
        "Mach-O header preserved": mutated[:28] == original[:28],
        "code section preserved": text_after == text_before,
        "object remains parseable": (
            reopened_architecture["arch"],
            reopened_architecture["bits"],
            reopened_architecture["format"],
            reopened_architecture["machine"],
        )
        == case["architecture"],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_x86_string_obfuscation_mutates_unreferenced_object_data(tmp_path: Path) -> None:
    _assert_macho_object_string_mutation(tmp_path, "macho_x86_string_obfuscation.o")


@pytest.mark.integration
def test_macho_arm32_string_obfuscation_mutates_unreferenced_object_data(tmp_path: Path) -> None:
    _assert_macho_object_string_mutation(tmp_path, "macho_arm32_string_obfuscation.o")
