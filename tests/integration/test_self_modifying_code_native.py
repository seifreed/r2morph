"""Native runtime checks for the self-modifying code decryptors."""

from __future__ import annotations

import platform
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.conftest import _compile_elf_x86_64_binary
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ELF_X86_64_SOURCE = """
.text
.globl _start
.type _start,@function
_start:
    call compute
    movl %eax, %edi
    movl $60, %eax
    syscall
.size _start, .-_start
.type compute,@function
compute:
    movl $40, %eax
    addl $2, %eax
    movl %eax, %ecx
    addl $0, %ecx
    movl %ecx, %eax
    ret
.size compute, .-compute
.section .cave,"ax",@progbits
.space 512, 0x90
"""


def test_elf_x86_64_self_modifying_code_preserves_native_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Linux x86-64 is required to execute the mprotect syscall stub")

    binary_path = _compile_elf_x86_64_binary(tmp_path, "elf_x86_64_self_modifying", _ELF_X86_64_SOURCE)
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["functions_encrypted"] == 1, f"ELF x86-64 function was not encrypted: {result!r}")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86-64 self-modifying-code stub changed native execution",
    )
