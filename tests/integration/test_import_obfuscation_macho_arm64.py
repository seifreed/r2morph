"""Native evidence for bounded AArch64 Mach-O import indirection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_macho_arm64"
_NOP = bytes.fromhex("1f2003d5")
_AARCH64_BRANCH_MASK = 0xFC000000
_AARCH64_B_OPCODE = 0x14000000
_AARCH64_BRANCH_IMMEDIATE_MIN = -(1 << 25)
_AARCH64_BRANCH_IMMEDIATE_MAX = (1 << 25) - 1


def _sign(path: Path) -> None:
    codesign = shutil.which("codesign")
    if codesign is None:
        raise FileNotFoundError("codesign is required for native AArch64 Mach-O execution")
    run_command([codesign, "-s", "-", "--force", path], check=True, timeout=30)


def _run(path: Path):
    return run_command([path], capture_output=True, check=False, text=True, timeout=15)


def test_arm64_branch_encoding_checks_alignment_and_range() -> None:
    address = 0x1000
    for immediate in (_AARCH64_BRANCH_IMMEDIATE_MIN, _AARCH64_BRANCH_IMMEDIATE_MAX):
        target = address + immediate * 4
        encoded = ImportTableObfuscationPass._encode_arm64_branch(address, target, link=True)
        expect(encoded is not None)
        expect(ImportTableObfuscationPass._arm64_branch_target(address, int.from_bytes(encoded, "little")) == target)

    expect(
        ImportTableObfuscationPass._encode_arm64_branch(
            address, address + (_AARCH64_BRANCH_IMMEDIATE_MAX + 1) * 4, link=False
        )
        is None
    )
    expect(
        ImportTableObfuscationPass._encode_arm64_branch(
            address, address + (_AARCH64_BRANCH_IMMEDIATE_MIN - 1) * 4, link=False
        )
        is None
    )
    expect(ImportTableObfuscationPass._encode_arm64_branch(address, address + 2, link=False) is None)


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_preserves_native_import_call(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine() not in {"arm64", "aarch64"}:
        pytest.skip("native AArch64 Mach-O execution requires Apple Silicon macOS")

    baseline_path = tmp_path / "baseline"
    protected_path = tmp_path / "protected"
    shutil.copy2(_FIXTURE, baseline_path)
    shutil.copy2(_FIXTURE, protected_path)
    _sign(baseline_path)
    baseline = _run(baseline_path)

    with Binary(protected_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(call_xrefs) == 1, f"expected one puts BL, got {call_xrefs!r}")
        call_site = int(call_xrefs[0]["from"])
        original_call = binary.read_bytes(call_site, 4)
        caves = mutation_pass._find_arm64_macho_caves(binary)
        expect(caves, "expected the guarded AArch64 text cave")
        expected_stub = caves[0].address

        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    _sign(protected_path)
    transformed = _run(protected_path)
    puts_record = next(record for record in records if record["metadata"].get("import_name") == "puts")
    stub_address = int(puts_record["metadata"]["stub_address"])
    with Binary(protected_path, writable=False) as binary:
        binary.analyze("aaa")
        patched_call = binary.read_bytes(call_site, 4)
        stub = binary.read_bytes(stub_address, 4)

    call_word = int.from_bytes(patched_call, "little")
    stub_word = int.from_bytes(stub, "little")
    expect(
        result["format"] == "Mach-O"
        and result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and original_call != patched_call
        and ImportTableObfuscationPass._arm64_branch_target(call_site, call_word) == expected_stub
        and stub_word & _AARCH64_BRANCH_MASK == _AARCH64_B_OPCODE
        and ImportTableObfuscationPass._arm64_branch_target(stub_address, stub_word) == imported["address"]
        and (baseline.returncode, baseline.stdout, baseline.stderr)
        == (transformed.returncode, transformed.stdout, transformed.stderr)
        == (0, "macho-import-obfuscation-arm64\n", ""),
        f"{result=}, {puts_record=}, {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_arm64_import_obfuscation_rejects_unprotected_cave_without_writes(tmp_path: Path) -> None:
    rejected = tmp_path / "unprotected-cave"
    shutil.copy2(_FIXTURE, rejected)
    with Binary(rejected, writable=True) as binary:
        binary.analyze("aaa")
        guard_address = next(item.address for item in ImportTableObfuscationPass()._find_arm64_macho_caves(binary)) - 4
        expect(binary.write_bytes(guard_address, _NOP), "failed to invalidate cave guard")
        binary.save()

    before = rejected.read_bytes()
    with Binary(rejected, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0 and rejected.read_bytes() == before)
