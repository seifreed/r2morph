"""Native parity gate for the applied ELF x86-64 dispatcher transformation."""

from __future__ import annotations

import platform
import shutil
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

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
_OBSERVED_OUTPUT_SIZE = 32
_STATUS_FLAGS_MASK = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 11)
_ZERO_FLAG_MASK = 1 << 6
_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    xor %ebp, %ebp
    mov $0, %edi
    call target
    pushfq
    pop %r10
    mov %rax, observed(%rip)
    mov %r10, observed+8(%rip)
    mov $1, %edi
    call target
    pushfq
    pop %r10
    mov %rax, observed+16(%rip)
    mov %r10, observed+24(%rip)
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $32, %edx
    syscall
    mov $60, %eax
    mov $1, %edi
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
.section .data
.balign 8
observed: .quad 0, 0, 0, 0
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
    expect(
        before.returncode == _EXPECTED_EXIT_CODE and len(before.stdout) == _OBSERVED_OUTPUT_SIZE,
        f"baseline returned unexpected observables: {before!r}",
    )
    zero_result, zero_flags, nonzero_result, nonzero_flags = struct.unpack("<QQQQ", before.stdout)
    expect((zero_result, nonzero_result) == (1, 0), f"fixture did not exercise both branch outcomes: {before.stdout!r}")
    expect(
        bool(zero_flags & _ZERO_FLAG_MASK) and not bool(nonzero_flags & _ZERO_FLAG_MASK),
        f"fixture did not capture both CMP outcomes: {before.stdout.hex()}",
    )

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
    after_values = struct.unpack("<QQQQ", after.stdout)
    expect(
        after.returncode == before.returncode
        and after.stderr == before.stderr
        and len(after.stdout) == _OBSERVED_OUTPUT_SIZE,
        f"native result or CMP flags changed: {before!r} -> {after!r}",
    )
    expect(
        (after_values[0], after_values[2]) == (zero_result, nonzero_result)
        and (after_values[1] & _STATUS_FLAGS_MASK, after_values[3] & _STATUS_FLAGS_MASK)
        == (zero_flags & _STATUS_FLAGS_MASK, nonzero_flags & _STATUS_FLAGS_MASK),
        "flattened dispatcher changed returned values or defined status flags: "
        f"{before.stdout.hex()} -> {after.stdout.hex()}",
    )


@pytest.mark.skipif(sys.platform != "linux" or platform.machine() != _X86_64, reason="requires native Linux x86-64")
def test_control_flow_flattening_dispatcher_rejection_restores_native_elf_bytes(tmp_path: Path) -> None:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires a native C/assembly compiler")

    source = tmp_path / "dispatcher-rollback.S"
    original = tmp_path / "original-rollback"
    mutated = tmp_path / "mutated-rollback"
    source.write_text(_ASSEMBLY)
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(original)],
        check=True,
        capture_output=True,
        text=True,
    )
    before_bytes = original.read_bytes()
    before_result = run_command([str(original)], check=False, capture_output=True)
    shutil.copyfile(original, mutated)
    mutated.chmod(0o700)
    mutation_pass = ControlFlowFlatteningPass(
        {"probability": 1.0, "max_functions_to_flatten": 1, "min_blocks_required": 3}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda _binary, _address: {},
            validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False),
        )
    )

    with Binary(mutated, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    after_bytes = mutated.read_bytes()
    after_result = run_command([str(mutated)], check=False, capture_output=True)
    expect(result["functions_mutated"] == 0, f"rejected CFF was counted as applied: {result!r}")
    expect(not mutation_pass.get_records(), "rejected CFF records were not discarded")
    expect(after_bytes == before_bytes, "rejected dispatcher transformation did not restore the full ELF image")
    expect(
        (after_result.returncode, after_result.stdout, after_result.stderr)
        == (before_result.returncode, before_result.stdout, before_result.stderr),
        f"native behavior changed after rejected and rolled-back CFF: {before_result!r} -> {after_result!r}",
    )
