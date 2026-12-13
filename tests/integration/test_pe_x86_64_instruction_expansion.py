"""Bounded native PE x86-64 instruction-expansion regression cases."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_MIN_PARTIAL_WRITE_LENGTH = 2


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE x86-64 compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(function for function in binary.get_functions() if function.get("name", "").endswith("expand_result"))


def _new_pass(probability: float = 1.0) -> InstructionExpansionPass:
    return InstructionExpansionPass({"probability": probability, "max_expansions_per_function": 1, "seed": 20261213})


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    harness = tmp_path / "expansion_x86_64.c"
    harness.write_text(
        "#include <inttypes.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "uint32_t expand_result(uint32_t value);\n"
        "int main(void) {\n"
        "  static const uint32_t values[] = {0, 1, 41, 0x7fffffffU, 0x80000000U, 0xffffffffU};\n"
        "  for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i)\n"
        '    printf("%08" PRIx32 ":%08" PRIx32 "\\n", values[i], expand_result(values[i]));\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    assembly = tmp_path / "expansion_x86_64.S"
    assembly.write_text(
        ".text\n"
        ".globl expand_result\n"
        ".def expand_result; .scl 2; .type 32; .endef\n"
        "expand_result:\n"
        "  movl %ecx, %eax\n"
        "  shll $1, %eax\n"
        "  addl $2, %eax\n"
        "  .rept 20\n"
        "  nop\n"
        "  .endr\n"
        "  ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "expansion_x86_64.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(harness), str(assembly)], check=True)
    return binary_path, runtime


@pytest.mark.integration
def test_pe_x86_64_instruction_expansion_preserves_native_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE x86-64 fixture failed: {original!r}")

    mutation_pass = _new_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["mutations_applied"] == 1, f"PE x86-64 expansion did not mutate exactly one instruction: {result!r}")
    expect(records and records[0].original_disasm.lower().startswith("shl"), "fixture SHL was not expanded")
    expect("add" in records[0].mutated_disasm.lower(), "SHL was not expanded to its equivalent ADD")
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE x86-64 integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"instruction expansion changed native PE output: {original!r} -> {mutated!r}",
    )
    expect(binary_path.read_bytes() != original_image, "successful PE x86-64 expansion did not change the image")


@pytest.mark.integration
def test_pe_x86_64_instruction_expansion_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, _runtime = _build_fixture(tmp_path)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = _new_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 0, f"probability=0 expanded a PE x86-64 instruction: {result!r}")
        expect(not mutation_pass.get_records(), "probability=0 retained PE x86-64 expansion records")
    expect(binary_path.read_bytes() == original, "probability=0 changed the PE x86-64 image")


@pytest.mark.integration
def test_pe_x86_64_instruction_expansion_validation_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_path, runtime = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original = _execute(original_path, runtime)
    expect(original.returncode == 0, "original optimized PE x86-64 fixture failed")
    session = MorphSession(tmp_path / "expansion-x86-64-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
    expect(result["mutations_applied"] == 0, f"rejected PE x86-64 expansion was counted: {result!r}")
    expect(validation_calls and "shl" in validation_calls[0].get("original_disasm", "").lower())
    expect(not mutation_pass.get_records(), "validation rejection retained PE x86-64 expansion records")
    expect(working_path.read_bytes() == original_image, "validation rejection failed to restore the full PE image")
    restored = _execute(working_path, runtime)
    expect((restored.returncode, restored.stdout) == (original.returncode, original.stdout))
    expect(session.cleanup(), "PE x86-64 expansion validation session cleanup failed")


@pytest.mark.integration
def test_pe_x86_64_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, "original optimized PE x86-64 fixture failed")
    write_state: dict[str, Any] = {}
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        mutation_pass = _new_pass()
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                previous = binary.read_bytes(address, len(data))
                if len(data) < _MIN_PARTIAL_WRITE_LENGTH:
                    return False
                write_state.update(address=address, original_bytes=previous)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86-64 instruction write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
    expect(write_state, "fixture did not exercise a partial PE x86-64 instruction write")
    expect(result["mutations_applied"] == 0, f"partial PE x86-64 expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE x86-64 expansion records")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the full PE x86-64 image")
    restored = _execute(binary_path, runtime)
    expect((restored.returncode, restored.stdout) == (original.returncode, original.stdout))
