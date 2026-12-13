"""Bounded native PE x86 register-substitution checks."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_MIN_PARTIAL_WRITE_LENGTH = 2


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if is_windows and compiler is None:
        raise RuntimeError("a MinGW x86 compiler is required for native Windows PE tests")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE x86 compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(function for function in binary.get_functions() if function.get("name", "").endswith("carry_result"))


def _new_pass() -> RegisterSubstitutionPass:
    return RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    harness = tmp_path / "register_x86.c"
    harness.write_text(
        "#include <inttypes.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "uint32_t carry_result(uint32_t value);\n"
        "static uint32_t (* volatile target)(uint32_t) = carry_result;\n"
        "int main(void) {\n"
        "  static const uint32_t values[] = {0, 1, 41, 0x7fffffffU, 0xfffffffeU, 0xffffffffU};\n"
        "  for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {\n"
        "    uint32_t result = target(values[i]);\n"
        '    printf("%08" PRIx32 ":%08" PRIx32 "\\n", values[i], result);\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    assembly = tmp_path / "register_x86.S"
    assembly.write_text(
        ".text\n"
        ".globl _carry_result\n"
        ".def _carry_result; .scl 2; .type 32; .endef\n"
        "_carry_result:\n"
        "  movl 4(%esp), %ecx\n"
        "  addl $1, %ecx\n"
        "  jnc 1f\n"
        "  incl %ecx\n"
        "1:\n"
        "  movl %ecx, %eax\n"
        "  ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "register_x86.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(harness), str(assembly)], check=True)
    return binary_path, runtime


@pytest.mark.integration
def test_pe_x86_register_substitution_preserves_carry_branch_and_optimized_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"optimized PE x86 fixture failed before mutation: {original!r}")

    mutation_pass = _new_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["mutations_applied"] > 0, f"PE x86 register substitution made no change: {result!r}")
    expect(records, "PE x86 register substitution retained no mutation evidence")
    expect(
        all(
            record.metadata.get("original_register") == "ecx"
            and record.metadata.get("substitute_register") in {"edx"}
            and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes))
            for record in records
        ),
        f"controlled PE x86 ECX fixture did not use an equal-length EDX substitution: "
        f"{[record.to_dict() for record in records]!r}",
    )
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE x86 integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        {
            "original": (original.returncode, original.stdout),
            "mutated": (mutated.returncode, mutated.stdout),
            "records": [record.to_dict() for record in records],
        },
    )
    expect(binary_path.read_bytes() != original_image, "successful PE x86 substitution did not change the image")


@pytest.mark.integration
def test_pe_x86_register_substitution_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, _runtime = _build_fixture(tmp_path)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 1})
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 0, f"probability=0 applied a PE x86 mutation: {result!r}")
        expect(not mutation_pass.get_records(), "probability=0 retained PE x86 mutation records")
    expect(binary_path.read_bytes() == original, "probability=0 changed the PE x86 image")


@pytest.mark.integration
def test_pe_x86_register_substitution_validation_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_path, runtime = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original_execution = _execute(original_path, runtime)
    expect(original_execution.returncode == 0, "original optimized PE x86 fixture failed")
    session = MorphSession(tmp_path / "register-x86-validation-rollback")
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
    expect(result["mutations_applied"] == 0, f"rejected PE x86 mutations were counted: {result!r}")
    expect(
        validation_calls
        and all(
            record.get("function_address") == target["addr"]
            and record.get("metadata", {}).get("original_register") == "ecx"
            and record.get("metadata", {}).get("substitute_register") == "edx"
            for record in validation_calls
        ),
        "validation rejection did not validate the controlled ECX -> EDX candidate",
    )
    expect(not mutation_pass.get_records(), "validation rejection retained PE x86 mutation records")
    expect(working_path.read_bytes() == original_image, "validation rejection failed to restore the full PE x86 image")
    rejected = _execute(working_path, runtime)
    expect(
        (rejected.returncode, rejected.stdout) == (original_execution.returncode, original_execution.stdout),
        "validation rejection changed PE x86 fixture output",
    )
    expect(session.cleanup(), "PE x86 register-substitution validation session cleanup failed")


@pytest.mark.integration
def test_pe_x86_register_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_execution = _execute(binary_path, runtime)
    expect(original_execution.returncode == 0, "original optimized PE x86 fixture failed")
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        mutation_pass = _new_pass()
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                if len(data) < _MIN_PARTIAL_WRITE_LENGTH:
                    return False
                write_state.update(address=address, original_bytes=original_bytes)
                expect(
                    original_write(address, data[:1]),
                    "could not inject the partial PE x86 register write",
                )
                return False
            if address == write_state["address"] and data == write_state["original_bytes"]:
                return original_write(address, data)
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not exercise a partial PE x86 register write")
    expect(result["mutations_applied"] == 0, f"partial PE x86 register writes were counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE x86 mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write did not restore the full PE x86 image")
    restored = _execute(binary_path, runtime)
    expect(
        (restored.returncode, restored.stdout) == (original_execution.returncode, original_execution.stdout),
        f"partial-write rollback changed PE x86 output: {original_execution!r} -> {restored!r}",
    )
