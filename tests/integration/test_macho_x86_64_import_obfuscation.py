"""Differential execution evidence for x86-64 Mach-O import indirection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_RELATIVE_BRANCH_SIZE_BYTES = 5
_RELATIVE_CALL_OPCODE = 0xE8
_RELATIVE_JUMP_OPCODE = 0xE9


class _FailPartialCallSiteWrite:
    """Leave a torn call-site displacement before rejecting the write."""

    def __init__(self, binary: Binary, call_site: int, original: bytes) -> None:
        self._binary = binary
        self._call_site = call_site
        self._original = original
        self._failed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == self._call_site and data != self._original and not self._failed:
            self._failed = True
            expect(self._binary.write_bytes(address, data[:2]), "could not inject partial Mach-O call-site write")
            return False
        return self._binary.write_bytes(address, data)


class _FailPartialFirstWrite:
    """Leave a partially written cave stub before rejecting the first write."""

    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._failed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if not self._failed:
            self._failed = True
            expect(self._binary.write_bytes(address, data[:2]), "could not inject partial Mach-O stub write")
            return False
        return self._binary.write_bytes(address, data)


def _build_x86_64_macho_with_import_cave(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the x86-64 Mach-O integration test")
    source = tmp_path / "macho_import_obfuscation.c"
    source.write_text(
        "#include <stdio.h>\n"
        '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"'
        '        ".globl _import_obfuscation_cave\\n"'
        '        "_import_obfuscation_cave:\\n"'
        '        ".rept 4096\\n nop\\n .endr\\n");\n'
        'int main(void) { puts("macho-import-obfuscation"); return 0; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_import_obfuscation"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute_x86_64_macho(binary: Path):
    return run_command(
        ["/usr/bin/arch", "-x86_64", binary],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )


def _require_x86_64_macho_runtime() -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if run_command(["/usr/bin/arch", "-x86_64", "/usr/bin/true"], timeout=10).returncode != 0:
        pytest.skip("x86-64 Mach-O execution requires Rosetta or an Intel macOS host")


def _relative_target(instruction: bytes, address: int) -> int:
    expect(
        len(instruction) == _RELATIVE_BRANCH_SIZE_BYTES
        and instruction[0] in {_RELATIVE_CALL_OPCODE, _RELATIVE_JUMP_OPCODE}
    )
    displacement = int.from_bytes(instruction[1:], "little", signed=True)
    return address + len(instruction) + displacement


@pytest.mark.integration
def test_macho_x86_64_import_obfuscation_preserves_rosetta_observables(tmp_path: Path) -> None:
    _require_x86_64_macho_runtime()

    original = _build_x86_64_macho_with_import_cave(tmp_path)
    protected = tmp_path / "macho_import_obfuscation.mutated"
    shutil.copy2(original, protected)
    baseline = _execute_x86_64_macho(original)

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 100, "seed": 20261205})
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        original_call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(original_call_xrefs) == 1, f"expected one puts call site, found {original_call_xrefs!r}")
        call_site = original_call_xrefs[0]["from"]
        original_call = binary.read_bytes(call_site, 5)

        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    imports = [record for record in records if record["metadata"].get("import_name") == "puts"]
    expect(len(imports) == 1, f"expected one puts indirection record, found {records!r}")
    metadata = imports[0]["metadata"]
    stub_address = metadata["stub_address"]
    with Binary(protected, writable=False) as binary:
        binary.analyze("aaa")
        mutated_call = binary.read_bytes(call_site, 5)
        jump_stub = binary.read_bytes(stub_address, 5)

    transformed = _execute_x86_64_macho(protected)
    expect(
        result["format"] == "Mach-O"
        and result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and original_call != mutated_call
        and _relative_target(mutated_call, call_site) == stub_address
        and jump_stub[0] == _RELATIVE_JUMP_OPCODE
        and _relative_target(jump_stub, stub_address) == imported["address"]
        and (baseline.returncode, baseline.stdout, baseline.stderr)
        == (transformed.returncode, transformed.stdout, transformed.stderr)
        == (0, "macho-import-obfuscation\n", ""),
        f"{result=}, {metadata=}, {baseline=}, {transformed=}",
    )


@pytest.mark.integration
def test_macho_x86_64_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_runtime()
    target = _build_x86_64_macho_with_import_cave(tmp_path)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 100, "seed": 20261205})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"probability=0 applied Mach-O import mutation: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O import records")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_import_obfuscation_rolls_back_partial_call_site_write(tmp_path: Path) -> None:
    _require_x86_64_macho_runtime()
    target = _build_x86_64_macho_with_import_cave(tmp_path)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 100, "seed": 20261205})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        imported = next(item for item in mutation_pass._get_imports_macho(binary) if item["name"] == "puts")
        call_xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        expect(len(call_xrefs) == 1, f"expected one puts call site, found {call_xrefs!r}")
        call_site = call_xrefs[0]["from"]
        original_call = binary.read_bytes(call_site, _RELATIVE_BRANCH_SIZE_BYTES)
        result = mutation_pass.apply(_FailPartialCallSiteWrite(binary, call_site, original_call))
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"partial call-site write unexpectedly succeeded: {result!r}")
    expect(not mutation_pass.get_records(), "failed Mach-O call-site write retained import records")
    expect(target.read_bytes() == original, "failed Mach-O call-site write did not restore the full image")


@pytest.mark.integration
def test_macho_x86_64_import_obfuscation_rolls_back_partial_stub_write(tmp_path: Path) -> None:
    _require_x86_64_macho_runtime()
    target = _build_x86_64_macho_with_import_cave(tmp_path)
    original = target.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 100, "seed": 20261205})

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(_FailPartialFirstWrite(binary))
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"partial stub write unexpectedly succeeded: {result!r}")
    expect(not mutation_pass.get_records(), "failed Mach-O stub write retained import records")
    expect(target.read_bytes() == original, "failed Mach-O stub write did not restore the full image")
