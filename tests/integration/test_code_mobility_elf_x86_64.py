"""Native semantic evidence for ELF x86-64 CodeMobility."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_EXPECTED_EXIT_CODE = 42
_SOURCE = """\
.text
.globl _start
.type _start,@function
_start:
    call compute
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.type compute,@function
compute:
    mov $40, %eax
    add $2, %eax
    add $0, %eax
    ret
.size compute, .-compute
.type code_mobility_cave,@function
code_mobility_cave:
    .rept 128
    nop
    .endr
    ret
.size code_mobility_cave, .-code_mobility_cave
"""


def _build_fixture(tmp_path: Path, compiler: str, *, file_type: str = "ET_EXEC") -> Path:
    suffix = {"ET_EXEC": "", "ET_REL": ".o", "ET_DYN": ".pie"}[file_type]
    binary_path = tmp_path / f"code_mobility_elf_x86_64{suffix}"
    command = (
        [compiler, "-c"]
        if file_type == "ET_REL"
        else [compiler, "-nostdlib", "-pie" if file_type == "ET_DYN" else "-static", "-Wl,-e,_start"]
    )
    if file_type == "ET_REL" and platform.system() == "Darwin":
        command.extend(["-target", "x86_64-linux-gnu"])
    command.extend(["-x", "assembler", "-o", str(binary_path), "-"])
    built = run_command(command, input=_SOURCE, text=True, timeout=30)
    expect(built.returncode == 0, f"failed to build ELF fixture: {built.stderr}")
    return binary_path


@pytest.mark.integration
def test_elf_x86_64_code_mobility_preserves_native_result(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF x86-64 CodeMobility proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("ELF x86-64 CodeMobility proof requires a C/assembler toolchain")

    binary_path = _build_fixture(tmp_path, compiler)
    original_bytes = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 31}).apply(binary)
    mutated = run_command([binary_path], text=True, timeout=30)

    expect(result["blocks_moved"] > 0, f"ELF x86-64 CodeMobility moved no block: {result!r}")
    expect(binary_path.read_bytes() != original_bytes, "ELF x86-64 CodeMobility did not change the fixture")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_EXPECTED_EXIT_CODE, "", ""),
        f"ELF x86-64 CodeMobility changed native result: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_code_mobility_rolls_back_rejected_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF x86-64 CodeMobility rollback proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("ELF x86-64 CodeMobility proof requires a C/assembler toolchain")

    binary_path = _build_fixture(tmp_path, compiler)
    original_bytes = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes
        addresses_rejected: set[int] = set()
        rejected_any = False

        def partially_reject_first_write(address: int, payload: bytes) -> bool:
            nonlocal rejected_any
            if address not in addresses_rejected:
                rejected_any = True
                addresses_rejected.add(address)
                if payload:
                    real_write_bytes(address, payload[:1])
                return False
            addresses_rejected.remove(address)
            return real_write_bytes(address, payload)

        monkeypatch.setattr(binary, "write_bytes", partially_reject_first_write)
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 31}).apply(binary)
    after = run_command([binary_path], text=True, timeout=30)

    expect(rejected_any, "CodeMobility did not attempt a relocation write")
    expect(result["blocks_moved"] == 0, f"CodeMobility accepted a rejected partial write: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "CodeMobility failed to restore all partial writes")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (after.returncode, after.stdout, after.stderr)
        == (_EXPECTED_EXIT_CODE, "", ""),
        f"CodeMobility rollback changed native execution: {original=}, {after=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_code_mobility_rejects_relocatable_object_without_writes(tmp_path: Path) -> None:
    if platform.system() not in {"Linux", "Darwin"}:
        pytest.skip("ELF x86-64 relocatable-object analysis requires Linux or macOS")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("ELF x86-64 CodeMobility proof requires a C/assembler toolchain")

    binary_path = _build_fixture(tmp_path, compiler, file_type="ET_REL")
    original_bytes = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 31}).apply(binary)

    expect(result["blocks_moved"] == 0, f"CodeMobility accepted unsupported ELF ET_REL: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "unsupported ELF ET_REL input was modified")


@pytest.mark.integration
@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"},
    reason="ELF x86-64 ET_DYN analysis requires Linux x86-64",
)
def test_elf_x86_64_code_mobility_rejects_pie_without_writes(tmp_path: Path) -> None:
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("ELF x86-64 CodeMobility proof requires a C/assembler toolchain")

    binary_path = _build_fixture(tmp_path, compiler, file_type="ET_DYN")
    original_bytes = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 31}).apply(binary)

    expect(result["blocks_moved"] == 0, f"CodeMobility accepted unsupported ELF ET_DYN: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "unsupported ELF ET_DYN input was modified")
