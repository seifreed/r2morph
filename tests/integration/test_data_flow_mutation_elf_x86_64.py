"""Native semantic evidence for ELF x86-64 DataFlowMutation."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_EXPECTED_EXIT_CODE = 42


def _require_linux_x86_64() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("DataFlowMutation ELF x86-64 execution proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("DataFlowMutation ELF x86-64 proof requires a C/assembler toolchain")
    return compiler


def _build_fixture(tmp_path: Path, compiler: str, fixture: str) -> Path:
    output = tmp_path / f"data_flow_mutation_{fixture.removesuffix('.s')}"
    run_command(
        [
            compiler,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            str(_FIXTURES / fixture),
            "-o",
            output,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return output


def _execute(binary_path: Path) -> tuple[int, str, str]:
    result = run_command([binary_path], text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_elf_x86_64_data_flow_mutates_dead_register_and_preserves_execution(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    binary_path = _build_fixture(tmp_path, compiler, "data_flow_mutation_elf_x86_64_dead.s")
    before_bytes = binary_path.read_bytes()
    original = _execute(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 31}).apply(binary)

    mutated = _execute(binary_path)
    expect(result["mutations_applied"] > 0, f"ELF x86-64 dead register was not mutated: {result!r}")
    expect(binary_path.read_bytes() != before_bytes, "DataFlowMutation did not change the ELF fixture")
    expect(
        original == mutated == (_EXPECTED_EXIT_CODE, "", ""),
        f"ELF x86-64 dead-register mutation changed native result: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_data_flow_preserves_live_register_without_writes(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    binary_path = _build_fixture(tmp_path, compiler, "data_flow_mutation_elf_x86_64_live.s")
    before_bytes = binary_path.read_bytes()
    original = _execute(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 31}).apply(binary)

    after = _execute(binary_path)
    expect(result["mutations_applied"] == 0, f"ELF x86-64 live register was mutated: {result!r}")
    expect(binary_path.read_bytes() == before_bytes, "DataFlowMutation wrote to a live-register fixture")
    expect(
        original == after == (_EXPECTED_EXIT_CODE, "", ""),
        f"ELF x86-64 live-register fixture changed native result: {original=}, {after=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_data_flow_preserves_flags_across_dead_register_substitution(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    binary_path = _build_fixture(tmp_path, compiler, "data_flow_mutation_elf_x86_64_flags.s")
    before_bytes = binary_path.read_bytes()
    original = _execute(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = _execute(binary_path)
    expect(result["mutations_applied"] == 1, f"expected one dead-register substitution: {result!r}")
    expect(len(records) == 1 and records[0].original_disasm.lower().startswith("mov "))
    expect(binary_path.read_bytes() != before_bytes, "DataFlowMutation did not change the flags fixture")
    expect(
        original == mutated == (1, "", ""),
        f"dead-register substitution changed a live condition flag: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_data_flow_skips_functions_crossing_call_abi_boundary(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    binary_path = _build_fixture(tmp_path, compiler, "data_flow_mutation_elf_x86_64_call.s")
    before_bytes = binary_path.read_bytes()
    original = _execute(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 1, "seed": 31}).apply(binary)

    after = _execute(binary_path)
    expect(result["mutations_applied"] == 0, f"function crossing call ABI was mutated: {result!r}")
    expect(binary_path.read_bytes() == before_bytes, "DataFlowMutation wrote across an unmodeled call ABI")
    expect(original == after == (_EXPECTED_EXIT_CODE, "", ""))
