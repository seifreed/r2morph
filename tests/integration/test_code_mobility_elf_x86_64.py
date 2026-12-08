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


@pytest.mark.integration
def test_elf_x86_64_code_mobility_preserves_native_result(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF x86-64 CodeMobility proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("ELF x86-64 CodeMobility proof requires a C/assembler toolchain")

    source = """\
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
    binary_path = tmp_path / "code_mobility_elf_x86_64"
    built = run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, "-"],
        input=source,
        text=True,
        timeout=30,
    )
    expect(built.returncode == 0, f"failed to build ELF fixture: {built.stderr}")

    original = run_command([binary_path], text=True, timeout=30)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 31}).apply(binary)
    mutated = run_command([binary_path], text=True, timeout=30)

    expect(result["blocks_moved"] > 0, f"ELF x86-64 CodeMobility moved no block: {result!r}")
    expect(
        original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE,
        f"ELF x86-64 CodeMobility changed native result: {original=}, {mutated=}, {result=}",
    )
