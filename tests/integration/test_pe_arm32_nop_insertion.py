"""Verify structural NOP mutation in a PE ARM32 Thumb preview fixture."""

from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_nop_insertion.exe"
_FIXTURE_SHA256 = "8dabb6167430df32269fcbddd564ebc3cb84ac95d46e694009b5ebca75d074cb"
_PE_ARMNT_MACHINE = 0x1C4


@pytest.mark.integration
def test_pe_arm32_nop_insertion_mutates_thumb_code_and_preserves_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    header_before = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = text["paddr"]
        text_before = original[text_start : text_start + text["size"]]
        mutation_pass = NopInsertionPass({"max_nops_per_function": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutation = records[0] if records else None

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_mutation = (
            reopened.read_bytes(mutation.start_address, len(bytes.fromhex(mutation.mutated_bytes)))
            if mutation is not None
            else b""
        )

    self_move_replacement = re.fullmatch(r"mov r(\d+), r\1", mutation.mutated_disasm) if mutation is not None else None
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARMNT machine": header_before["machine"] == _PE_ARMNT_MACHINE,
        "Thumb target": (architecture["arch"], architecture["bits"], architecture["format"]) == ("arm", 16, "PE32"),
        "one code mutation applied": result["mutations_applied"] == 1,
        "redundant Thumb instruction rewritten": mutation is not None and mutation.original_disasm == "mov r3, r3",
        "self-move remains semantics-neutral": self_move_replacement is not None,
        "rewritten bytes persisted": mutation is not None and persisted_mutation.hex() == mutation.mutated_bytes,
        "code changed": text_after != text_before,
        "header and file size preserved": read_pe_header(target) == header_before and len(mutated) == len(original),
        "data string preserved": b"pe-arm32-nop-evidence\0" in mutated,
        "PE remains parseable": (reopened_architecture["arch"], reopened_architecture["bits"]) == ("arm", 16),
    }
    expect(all(checks.values()), checks)
