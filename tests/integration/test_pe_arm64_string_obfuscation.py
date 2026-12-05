"""Verify bounded PE ARM64 string-data mutation with a real PE image."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_TARGET_STRING = b"pe-arm64-string-evidence"
_PE_ARM64_MACHINE = 0xAA64
_FIXTURE_SHA256 = "1e94f69047b6980c247511d493800e4bfde8490620c2f1c8899a4a966ca1207e"


@pytest.mark.integration
def test_pe_arm64_string_obfuscation_mutates_only_unreferenced_data(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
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
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 machine": header_before["machine"] == _PE_ARM64_MACHINE,
        "target architecture": (architecture["arch"], architecture["bits"], architecture["format"])
        == ("arm", 64, "PE32+"),
        "one string mutated": result["mutations_applied"] == 1,
        "string removed": _TARGET_STRING in original and _TARGET_STRING not in mutated,
        "file size preserved": len(mutated) == len(original),
        "code section preserved": text_after == text_before,
        "PE header preserved": read_pe_header(target) == header_before,
        "rewritten image remains ARM64": reopened_architecture["machine"] == "ARM64",
    }
    expect(all(checks.values()), checks)
