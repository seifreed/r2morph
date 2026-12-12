"""ELF x86-64 import-obfuscation layout and rollback regression tests."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.relocations.cave_finder import CaveFinder
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_elf_x86_64_rollback.s"
_NATIVE_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_elf_x86_64_native.s"
_X86_64_STUB_SIZE = 5
_NATIVE_EXPECTED = (42, b"import-obfuscation-elf64-ok\n", b"")


class _FailCallSiteWrite:
    """Proxy a real ELF binary while rejecting one selected call-site write."""

    def __init__(self, binary: Binary, failed_address: int) -> None:
        self._binary = binary
        self._failed_address = failed_address

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == self._failed_address:
            return False
        return self._binary.write_bytes(address, data)


def _compiler() -> tuple[str, list[str]]:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("cc")
        if compiler is not None:
            return compiler, []
    if platform.system() == "Darwin":
        compiler = shutil.which("clang")
        if compiler is not None:
            return compiler, ["-target", "x86_64-linux-gnu", "-fuse-ld=lld"]
    pytest.skip("ELF x86-64 rollback fixture requires Linux x86-64 or clang cross-linking")


def _build_fixture(tmp_path: Path) -> Path:
    compiler, target_flags = _compiler()
    output = tmp_path / "libimport_obfuscation_elf_x86_64.so"
    built = run_command(
        [
            compiler,
            *target_flags,
            "-shared",
            "-nostdlib",
            "-Wl,-soname,libimport_obfuscation_elf_x86_64.so",
            "-o",
            output,
            _FIXTURE,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(built.returncode == 0, f"failed to build ELF import fixture: {built.stderr}")
    return output


def _build_native_fixture(tmp_path: Path) -> Path:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-64 import execution requires Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("native ELF x86-64 import execution requires a C/assembler toolchain")
    output = tmp_path / "import_obfuscation_elf_x86_64"
    built = run_command(
        [
            compiler,
            "-no-pie",
            "-nostartfiles",
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-o",
            output,
            _NATIVE_FIXTURE,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(built.returncode == 0, f"failed to build native ELF import fixture: {built.stderr}")
    return output


def _run_native(binary_path: Path) -> tuple[int, bytes, bytes]:
    result = run_command([binary_path], check=False, capture_output=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_elf_x86_64_import_obfuscation_preserves_native_import_and_records_real_cave_bytes(
    tmp_path: Path,
) -> None:
    binary_path = _build_native_fixture(tmp_path)
    original_bytes = binary_path.read_bytes()
    original_behavior = _run_native(binary_path)
    expect(original_behavior == _NATIVE_EXPECTED, f"unexpected baseline behavior: {original_behavior!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = binary.r2.cmdj("iij") or []
        imported = next((item for item in imports if item.get("name") == "write"), None)
        expect(imported is not None, f"native ELF has no write import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {imported['plt']}") or []
        expect(len(xrefs) == 1, f"fixture must have one direct call to write: {xrefs!r}")
        call_site = int(xrefs[0]["from"])

        caves = CaveFinder(binary, min_size=16).find_caves()
        expect(caves and all(cave.is_executable for cave in caves), f"no executable cave found: {caves!r}")
        original_cave_bytes = {
            cave.address: binary.read_bytes(cave.address, _X86_64_STUB_SIZE)
            for cave in caves
            if cave.size >= _X86_64_STUB_SIZE
        }
        expect(original_cave_bytes, "executable cave did not fit a relative jump stub")

        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261212})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        expect(result["imports_obfuscated"] == 1, f"write import was not redirected: {result!r}")
        expect(result["call_sites_patched"] == 1, f"unexpected call-site count: {result!r}")
        expect(len(records) == 1, f"expected one mutation record: {records!r}")

        record = records[0]
        stub_address = int(record.metadata["stub_address"])
        call_bytes = binary.read_bytes(call_site, _X86_64_STUB_SIZE)
        stub_bytes = binary.read_bytes(stub_address, _X86_64_STUB_SIZE)
        expect(stub_address in original_cave_bytes, f"stub was written outside the discovered cave: {stub_address:#x}")
        expect(
            record.original_bytes == original_cave_bytes[stub_address].hex(),
            "record did not preserve original cave bytes",
        )
        expect(
            ImportTableObfuscationPass._x86_relative_branch_target(call_site, call_bytes) == stub_address,
            f"call site does not target the cave stub: {call_bytes.hex()}",
        )
        expect(
            ImportTableObfuscationPass._x86_relative_branch_target(stub_address, stub_bytes) == int(imported["plt"]),
            f"cave stub does not tail-jump to the write PLT: {stub_bytes.hex()}",
        )
        binary.save()

    expect(binary_path.read_bytes() != original_bytes, "applied import mutation did not change the ELF image")
    expect(_run_native(binary_path) == original_behavior == _NATIVE_EXPECTED, "mutated native import behavior changed")


@pytest.mark.integration
def test_elf_x86_64_import_obfuscation_rolls_back_stub_when_call_patch_fails(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original_bytes = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = binary.r2.cmdj("iij") or []
        puts = next((item for item in imports if item.get("name") == "puts"), None)
        expect(puts is not None, f"fixture has no puts import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {puts['plt']}") or []
        expect(len(xrefs) == 1, f"fixture should have one direct call site: {xrefs!r}")
        call_site = xrefs[0]["from"]
        caves = CaveFinder(binary, min_size=16).find_caves()
        expect(caves, "fixture did not expose its unreachable executable padding cave")
        cave_bytes = binary.read_bytes(caves[0].address, _X86_64_STUB_SIZE)
        expect(len(cave_bytes) == _X86_64_STUB_SIZE, "fixture cave is too short to hold the x86-64 jump stub")

        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261212}).apply(
            _FailCallSiteWrite(binary, call_site)
        )
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"failed call-site patch was reported as success: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "failed ELF x86-64 import patch left a stub in the cave")
