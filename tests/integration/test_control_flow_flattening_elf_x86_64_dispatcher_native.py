"""Native parity gate for the applied ELF x86-64 dispatcher transformation."""

from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_X86_64 = "x86_64"
_EXPECTED_EXIT_CODE = 1
_EXPECTED_MUTATED_FUNCTIONS = 1
_MIN_DISPATCHED_BLOCKS = 3
_EXPECTED_RECORD_COUNT = 2
_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    xor %ebp, %ebp
    mov $0, %edi
    call target
    mov %eax, %ebx
    mov $1, %edi
    call target
    add %eax, %ebx
    mov %ebx, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    cmp $0, %edi
    je .Lzero
    mov $0, %eax
    sete %al
    ret
.Lzero:
    mov $0, %eax
    sete %al
    ret
.size target, .-target

.rept 1024
    nop
.endr
.section .note.GNU-stack,"",@progbits
"""


@pytest.mark.skipif(sys.platform != "linux" or platform.machine() != _X86_64, reason="requires native Linux x86-64")
def test_control_flow_flattening_dispatcher_preserves_native_output(tmp_path: Path) -> None:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires a native C/assembly compiler")

    source = tmp_path / "dispatcher.S"
    original = tmp_path / "original"
    mutated = tmp_path / "mutated"
    source.write_text(_ASSEMBLY)
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(original)],
        check=True,
        capture_output=True,
        text=True,
    )
    before = run_command([str(original)], check=False, capture_output=True)
    expect(before.returncode == _EXPECTED_EXIT_CODE, f"baseline returned {before.returncode}")

    with Binary(original, writable=True) as binary:
        binary.analyze()
        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "max_functions_to_flatten": 1, "min_blocks_required": 3}
        )
        result = mutation_pass.apply(binary)
        expect(result["functions_mutated"] == _EXPECTED_MUTATED_FUNCTIONS, f"dispatcher was not applied: {result}")
        expect(result["jump_obfuscations"] >= _MIN_DISPATCHED_BLOCKS, f"too few blocks were dispatched: {result}")
        expect(len(mutation_pass.get_records()) == _EXPECTED_RECORD_COUNT, "expected cave payload and entry records")
        binary.save(mutated)

    after = run_command([str(mutated)], check=False, capture_output=True)
    expect(after.returncode == before.returncode, f"native result changed: {before.returncode} -> {after.returncode}")
