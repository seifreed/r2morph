"""Native PE x86-64 evidence for data-flow register substitutions."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PARTIAL_WRITE_LENGTH = 3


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


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(
        function for function in binary.get_functions() if function.get("name", "").endswith("data_flow_target")
    )


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    harness = tmp_path / "data_flow_harness.c"
    harness.write_text(
        "#include <inttypes.h>\n"
        "#include <stdio.h>\n"
        "uint64_t data_flow_target(void);\n"
        "int main(void) {\n"
        '  printf("%" PRIu64 "\\n", data_flow_target());\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    assembly = tmp_path / "data_flow_target.S"
    assembly.write_text(
        ".text\n"
        ".globl data_flow_target\n"
        ".def data_flow_target; .scl 2; .type 32; .endef\n"
        "data_flow_target:\n"
        "  movq $42, %r8\n"
        "  movq $42, %rax\n"
        "  ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "data_flow.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(harness), str(assembly)], check=True)
    return binary_path, runtime


def _prepare_target(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    binary.analyze("aa")
    target = _target_function(binary)
    monkeypatch.setattr(binary, "get_functions", lambda: [target])
    return target


@pytest.mark.integration
def test_pe_x86_64_data_flow_mutates_dead_register_and_preserves_native_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.strip() == b"42", f"original PE fixture failed: {original!r}")

    mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 20261213})
    with Binary(binary_path, writable=True) as binary:
        target = _prepare_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(result["mutations_applied"] == 1, f"PE x86-64 dead register was not mutated: {result!r}")
    expect(
        len(records) == 1
        and records[0].function_address == target["addr"]
        and records[0].metadata.get("original_register") == "r8"
        and records[0].metadata.get("substitute_register") == "r10"
        and records[0].original_disasm.lower().startswith("mov r8,")
        and records[0].mutated_disasm.lower().startswith("mov r10,"),
        f"controlled dead-register substitution was not recorded: {[record.to_dict() for record in records]!r}",
    )
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"data-flow mutation changed native output: {original=}, {mutated=}, {result=}",
    )
    expect(binary_path.read_bytes() != original_image, "successful data-flow mutation did not change the PE image")


@pytest.mark.integration
def test_pe_x86_64_data_flow_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.strip() == b"42", f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 1, "seed": 20261213})
        result = mutation_pass.apply(binary)

    after = _execute(binary_path, runtime)
    expect(result["mutations_applied"] == 0, f"probability=0 applied a mutation: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE image")
    expect((after.returncode, after.stdout) == (original.returncode, original.stdout), "no-op changed native output")


@pytest.mark.integration
def test_pe_x86_64_data_flow_partial_write_failure_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.strip() == b"42", f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        _prepare_target(binary, monkeypatch)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 20261213})
        original_write = binary.write_bytes
        partial_writes: list[tuple[int, bytes]] = []

        def fail_after_partial_write(address: int, data: bytes) -> bool:
            if not partial_writes:
                partial_writes.append((address, bytes(data)))
                expect(
                    len(data) >= _PARTIAL_WRITE_LENGTH,
                    f"candidate instruction is too short for partial-write injection: {data.hex()}",
                )
                original_bytes = binary.read_bytes(address, len(data))
                expect(data != original_bytes, "partial-write failure was injected before a real byte change")
                partial_written = original_write(address, data[:_PARTIAL_WRITE_LENGTH])
                expect(
                    partial_written
                    and binary.read_bytes(address, _PARTIAL_WRITE_LENGTH) != original_bytes[:_PARTIAL_WRITE_LENGTH],
                    "failure injection did not leave a changed instruction prefix to roll back",
                )
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(
        len(partial_writes) == 1 and partial_writes[0][1] != b"",
        "DataFlowMutation did not reach the injected partial-write failure",
    )
    expect(result["mutations_applied"] == 0, f"write-failed mutation was counted: {result!r}")
    expect(not records, "partial write failure retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write failure did not restore the full PE image")
    restored = _execute(binary_path, runtime)
    expect(
        (restored.returncode, restored.stdout) == (original.returncode, original.stdout),
        f"partial write failure changed native output: {original=}, {restored=}, {result=}",
    )
