"""Bounded native PE x86-64 register-substitution checks."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PARTIAL_WRITE_INDEX = 2


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    source = tmp_path / "register_flags.c"
    source.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "__attribute__((noinline)) uint32_t carry_result(uint32_t value, uint32_t *carry) {\n"
        "  uint32_t result; unsigned char flag;\n"
        '  __asm__ volatile("addl $1, %%eax\\n\\tsetb %%dl\\n\\tmovl %%eax, %%eax"\n'
        '                   : "=a"(result), "=d"(flag) : "0"(value) : "cc");\n'
        "  *carry = flag; return result;\n"
        "}\n"
        "__attribute__((noinline)) uint32_t transform(uint32_t value) {\n"
        "  volatile uint32_t a = value + 19U;\n"
        "  volatile uint32_t b = a ^ 0x13579bdfU;\n"
        "  return (b << 3) | (b >> 29);\n"
        "}\n"
        "int main(void) {\n"
        "  static const uint32_t values[] = {0, 1, 41, 0x7fffffffU, 0xfffffffeU, 0xffffffffU};\n"
        "  for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {\n"
        "    uint32_t carry = 0; uint32_t result = carry_result(values[i], &carry);\n"
        '    printf("%08x:%08x:%u:%08x\\n", values[i], result, carry, transform(values[i]));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "register_flags.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


@pytest.mark.integration
def test_pe_x86_64_register_substitution_preserves_live_flags_and_optimized_output(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"optimized PE fixture failed before mutation: {original!r}")

    mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["mutations_applied"] > 0, f"PE x86-64 register substitution made no change: {result!r}")
    expect(records, "register substitution did not retain mutation evidence")
    expect(
        all(record.metadata.get("original_register") for record in records),
        "mutation records omitted the original register",
    )
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        {
            "original": (original.returncode, original.stdout),
            "mutated": (mutated.returncode, mutated.stdout),
            "records": [record.to_dict() for record in records],
        },
    )
    expect(binary_path.read_bytes() != original_image, "successful mutation did not change the PE image")


@pytest.mark.integration
def test_pe_x86_64_register_substitution_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, _runtime = _build_fixture(tmp_path)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 1})
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 0, f"probability=0 applied a mutation: {result!r}")
        expect(not mutation_pass.get_records(), "probability=0 retained mutation records")
    expect(binary_path.read_bytes() == original, "probability=0 changed the PE image")


@pytest.mark.integration
def test_pe_x86_64_register_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path, runtime = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original_execution = _execute(original_path, runtime)
    expect(original_execution.returncode == 0, "original optimized PE fixture failed")
    session = MorphSession(tmp_path / "register-substitution-validation-rollback")
    working_path = session.start(original_path)
    mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
    expect(result["mutations_applied"] == 0, f"rejected mutations were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained mutation records")
    expect(working_path.read_bytes() == original_image, "validation rejection failed to restore the full PE image")
    rejected = _execute(working_path, runtime)
    expect(
        (rejected.returncode, rejected.stdout) == (original_execution.returncode, original_execution.stdout),
        "validation rejection changed native fixture output",
    )
    expect(session.cleanup(), "register-substitution validation session cleanup failed")


@pytest.mark.integration
def test_pe_x86_64_register_substitution_write_failure_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_execution = _execute(binary_path, runtime)
    expect(original_execution.returncode == 0, "original optimized PE fixture failed")
    mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        selected_candidate = None
        for function in binary.get_functions():
            candidates = mutation_pass._select_candidates(binary, [function], "x64")
            for candidate in candidates:
                candidate_function, candidate_instructions, candidate_registers = candidate
                if any(
                    mutation_pass._prepare_substitution(
                        binary, candidate_function, candidate_instructions, *register_pair
                    )
                    for register_pair in candidate_registers
                ):
                    selected_candidate = candidate
                    break
            if selected_candidate is not None:
                break
        expect(selected_candidate, "fixture did not expose a preparable register-substitution candidate")
        monkeypatch.setattr(mutation_pass, "_select_candidates", lambda *_args: [selected_candidate])
        original_write = binary.write_bytes
        writes: list[tuple[int, bytes]] = []

        def fail_second_mutation_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            if len(writes) == _PARTIAL_WRITE_INDEX:
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_second_mutation_write)
        result = mutation_pass.apply(binary)

    expect(
        len(writes) >= _PARTIAL_WRITE_INDEX,
        f"fixture did not exercise a partial write failure: {len(writes)=}",
    )
    expect(result["mutations_applied"] == 0, f"write-failed mutations were counted: {result!r}")
    expect(not mutation_pass.get_records(), "write failure retained mutation records")
    expect(binary_path.read_bytes() == original_image, "write failure did not restore the full PE image")
    restored = _execute(binary_path, runtime)
    expect(
        (restored.returncode, restored.stdout) == (original_execution.returncode, original_execution.stdout),
        "write failure changed native fixture output",
    )
