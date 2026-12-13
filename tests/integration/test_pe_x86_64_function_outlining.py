"""Native PE x86-64 transactional evidence for FunctionOutlining."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    harness = tmp_path / "function_outlining_harness.c"
    harness.write_text(
        "#include <stdio.h>\n"
        "int transform(int value);\n"
        "int main(void) {\n"
        '  printf("%d:%d:%d\\n", transform(11), transform(8), transform(20));\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    assembly = tmp_path / "function_outlining_target.S"
    assembly.write_text(
        ".text\n"
        ".globl transform\n"
        ".def transform; .scl 2; .type 32; .endef\n"
        ".p2align 4\n"
        "transform:\n"
        "  cmpl $9, %ecx\n"
        "  jle .Lsmall\n"
        "  leal 2(%rcx,%rcx,2), %eax\n"
        "  jmp .Ljoin\n"
        ".Lsmall:\n"
        "  leal 11(%rcx), %eax\n"
        ".Ljoin:\n"
        "  testl $1, %eax\n"
        "  jz .Ldone\n"
        "  xorl $0x1234, %eax\n"
        ".Ldone:\n"
        "  addl $5, %eax\n"
        "  ret\n"
        ".globl function_outlining_x86_64_cave\n"
        ".def function_outlining_x86_64_cave; .scl 2; .type 32; .endef\n"
        "function_outlining_x86_64_cave:\n"
        "  .rept 512\n"
        "  nop\n"
        "  .endr\n"
        "  ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "function_outlining_x86_64.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(harness), str(assembly)], check=True)
    return binary_path, runtime


def _execute(path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _observables(result: subprocess.CompletedProcess[Any], runtime: str | None) -> tuple[Any, ...]:
    values = (result.returncode, result.stdout)
    # Wine may emit host startup diagnostics on stderr; Windows does not.
    return values if runtime is not None else (*values, result.stderr)


@pytest.mark.integration
def test_pe_x86_64_function_outlining_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "seed": 20261213})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, f"probability-zero FunctionOutlining moved chunks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero FunctionOutlining retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero FunctionOutlining changed the PE image")
    after = _execute(binary_path, runtime)
    expect(_observables(after, runtime) == _observables(original, runtime), "no-op changed native execution")


@pytest.mark.integration
def test_pe_x86_64_function_outlining_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes
        pending_rollbacks: dict[int, bytes] = {}
        partial_failures: list[tuple[int, bytes]] = []

        def inject_partial_write_failure(address: int, payload: bytes) -> bool:
            rollback = pending_rollbacks.get(address)
            if rollback is not None and payload == rollback:
                pending_rollbacks.pop(address)
                return real_write_bytes(address, payload)

            before = binary.read_bytes(address, len(payload))
            if payload == before:
                return real_write_bytes(address, payload)

            first_change = next(
                (index for index, pair in enumerate(zip(before, payload, strict=True)) if pair[0] != pair[1]), None
            )
            if first_change is None:
                raise AssertionError("failure injection found no changed relocation byte")
            prefix_length = first_change + 1
            expect(
                real_write_bytes(address, payload[:prefix_length]),
                "failure injection could not write a changed prefix",
            )
            expect(
                binary.read_bytes(address, prefix_length) == payload[:prefix_length],
                "failure injection did not leave the intended partial relocation bytes",
            )
            pending_rollbacks[address] = before
            partial_failures.append((address, bytes(payload)))
            return False

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write_failure)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "min_chunks": 3, "max_chunks": 3, "seed": 20261213})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(bool(partial_failures), "FunctionOutlining did not reach a changed relocation write")
    expect(result["chunks_relocated"] == 0, f"FunctionOutlining accepted a rejected partial write: {result!r}")
    expect(not records, "partial-write failure retained FunctionOutlining records")
    expect(not pending_rollbacks, f"partial-write rollback was not completed for {pending_rollbacks!r}")
    expect(binary_path.read_bytes() == original_image, "partial FunctionOutlining write failed to restore full image")
    after = _execute(binary_path, runtime)
    expect(
        _observables(after, runtime) == _observables(original, runtime),
        f"partial-write rollback changed native execution: {original=}, {after=}, {result=}",
    )
