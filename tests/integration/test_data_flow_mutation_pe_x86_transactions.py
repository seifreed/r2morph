"""Native PE x86 evidence for bounded dead-register data-flow mutation."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PARTIAL_WRITE_LENGTH = 3
_INPUTS = (-1000, -1, 0, 1, 41, 2147483640, 2147483647)
_EXPECTED_OUTPUT = "".join(f"{value}:{(value + 7) & 0xFFFFFFFF}\n" for value in _INPUTS)


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE x86 compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _observables(result: Any, runtime: str | None) -> tuple[int, bytes] | tuple[int, bytes, bytes]:
    observed = (result.returncode, result.stdout)
    # Wine writes host startup diagnostics to stderr; native Windows checks stderr too.
    return observed if runtime is not None else (*observed, result.stderr)


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    harness = tmp_path / "data_flow_x86_harness.c"
    values = ", ".join(str(value) for value in _INPUTS)
    harness.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "uint32_t data_flow_target(int32_t value);\n"
        f"static const int32_t inputs[] = {{{values}}};\n"
        "int main(void) {\n"
        "  for (unsigned index = 0; index < sizeof(inputs) / sizeof(inputs[0]); ++index) {\n"
        '    printf("%d:%u\\n", inputs[index], data_flow_target(inputs[index]));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    assembly = tmp_path / "data_flow_x86_target.S"
    assembly.write_text(
        ".text\n"
        ".globl _data_flow_target\n"
        ".def _data_flow_target; .scl 2; .type 32; .endef\n"
        "_data_flow_target:\n"
        "  movl $42, %ecx\n"
        "  movl 4(%esp), %eax\n"
        "  addl $7, %eax\n"
        "  ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "data_flow_x86.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(harness), str(assembly)], check=True)
    return binary_path, runtime


def _prepare_target(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    binary.analyze("aa")
    target = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("data_flow_target")
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [target])
    return target


def _mutation_pass() -> DataFlowMutationPass:
    return DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 20261213})


@pytest.mark.integration
def test_pe_x86_data_flow_mutates_dead_register_and_preserves_native_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(
        original.returncode == 0 and original.stdout.decode("ascii").replace("\r\n", "\n") == _EXPECTED_OUTPUT,
        f"original PE x86 fixture failed: {original!r}",
    )

    mutation_pass = _mutation_pass()
    with Binary(binary_path, writable=True) as binary:
        target = _prepare_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] == 1, f"PE x86 dead register was not mutated: {result!r}")
    expect(
        len(records) == 1
        and records[0].function_address == target["addr"]
        and records[0].metadata.get("original_register") == "ecx"
        and records[0].metadata.get("substitute_register") != "ecx"
        and records[0].original_disasm.lower().startswith("mov ecx,")
        and records[0].mutated_disasm.lower().startswith("mov "),
        f"controlled dead-register substitution was not recorded: {[record.to_dict() for record in records]!r}",
    )
    expect(binary_path.read_bytes() != original_image, "successful PE x86 mutation did not change the image")
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE x86 integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        _observables(mutated, runtime) == _observables(original, runtime),
        f"PE x86 data-flow mutation changed native output: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_pe_x86_data_flow_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 1, "seed": 20261213})
        result = mutation_pass.apply(binary)
        binary.save()

    after = _execute(binary_path, runtime)
    expect(result["mutations_applied"] == 0, f"probability=0 applied a PE x86 mutation: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE x86 mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full PE x86 image")
    expect(_observables(after, runtime) == _observables(original, runtime), "probability=0 changed PE x86 output")


@pytest.mark.integration
def test_pe_x86_data_flow_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        _prepare_target(binary, monkeypatch)
        mutation_pass = _mutation_pass()
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not partial_writes:
                partial_writes.append((address, bytes(data)))
                expect(
                    len(data) >= _PARTIAL_WRITE_LENGTH,
                    f"candidate instruction is too short for partial-write injection: {data.hex()}",
                )
                original_bytes = binary.read_bytes(address, len(data))
                expect(data != original_bytes, "partial-write failure was injected before a real byte change")
                expect(real_write(address, data[:_PARTIAL_WRITE_LENGTH]))
                expect(
                    binary.read_bytes(address, _PARTIAL_WRITE_LENGTH) != original_bytes[:_PARTIAL_WRITE_LENGTH],
                    "failure injection did not leave changed instruction bytes to restore",
                )
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(partial_writes, "DataFlowMutation did not reach the injected PE x86 partial-write failure")
    expect(result["mutations_applied"] == 0, f"write-failed PE x86 mutation was counted: {result!r}")
    expect(not records, "partial-write failure retained PE x86 mutation records")
    expect(binary_path.read_bytes() == original_image, "partial-write failure did not restore the full PE x86 image")
    restored = _execute(binary_path, runtime)
    expect(_observables(restored, runtime) == _observables(original, runtime), "rollback changed PE x86 output")


@pytest.mark.integration
def test_pe_x86_data_flow_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_path, runtime = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original = _execute(original_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")
    session = MorphSession(tmp_path / "pe-x86-data-flow-validation-rollback")
    working_path = session.start(original_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _mutation_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        _prepare_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(validations, "validator rejection was not exercised for PE x86 DataFlowMutation")
    expect(result["mutations_applied"] == 0, f"validator-rejected PE x86 mutation was counted: {result!r}")
    expect(not records, "validator rejection retained PE x86 mutation records")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full PE x86 image")
    restored = _execute(working_path, runtime)
    expect(
        _observables(restored, runtime) == _observables(original, runtime), "validation rollback changed PE x86 output"
    )
