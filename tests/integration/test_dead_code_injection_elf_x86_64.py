"""Native Linux x86-64 semantic checks for dead-code NOP replacement."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_EXPECTED = (42, "dci-elf64-ok\n", "")
_CONFIG = {
    "probability": 1.0,
    "max_injections_per_function": 1,
    "min_padding_size": 16,
    "code_complexity": "medium",
    "seed": 2143,
}


def _require_native_linux_x86_64() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("DeadCodeInjection native ELF execution requires Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("DeadCodeInjection ELF integration requires a C/assembler toolchain")
    return compiler


def _build_fixture(source: Path, output: Path, compiler: str) -> None:
    built = run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-o", output, source],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    expect(built.returncode == 0, f"failed to build {source.name}: {built.stderr}")


def _run(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], check=False, capture_output=True, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


def _mutate(binary_path: Path) -> dict[str, Any]:
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DeadCodeInjectionPass(_CONFIG).apply(binary)
        binary.save()
    return result


@pytest.mark.integration
def test_elf_x86_64_dead_code_injection_mutates_flag_dead_padding_and_preserves_observables(
    tmp_path: Path,
) -> None:
    compiler = _require_native_linux_x86_64()
    original = tmp_path / "dci_flag_dead"
    mutated = tmp_path / "dci_flag_dead_mutated"
    _build_fixture(_FIXTURES / "dead_code_injection_elf_x86_64_flag_dead.s", original, compiler)
    shutil.copy2(original, mutated)

    original_bytes = original.read_bytes()
    original_result = _run(original)
    mutation = _mutate(mutated)
    mutated_result = _run(mutated)

    expect(mutation["mutations_applied"] > 0, f"fixture produced no DCI mutation: {mutation!r}")
    expect(mutated.read_bytes() != original_bytes, "DeadCodeInjection reported a mutation without changing bytes")
    expect(original_result == mutated_result == _EXPECTED, f"{original_result=}, {mutated_result=}, {mutation=}")


@pytest.mark.integration
def test_elf_x86_64_dead_code_injection_leaves_flag_live_padding_unchanged(tmp_path: Path) -> None:
    compiler = _require_native_linux_x86_64()
    binary_path = tmp_path / "dci_flag_live"
    _build_fixture(_FIXTURES / "dead_code_injection_elf_x86_64_flag_live.s", binary_path, compiler)

    original_bytes = binary_path.read_bytes()
    original_result = _run(binary_path)
    mutation = _mutate(binary_path)
    mutated_bytes = binary_path.read_bytes()

    expect(mutation["mutations_applied"] > 0, f"flag-neutral filler did not replace flag-live padding: {mutation!r}")
    expect(mutated_bytes != original_bytes, "DeadCodeInjection reported no change to flag-live padding")
    expect(original_result == _EXPECTED, f"unexpected baseline result: {original_result!r}")
    expect(_run(binary_path) == original_result, "flag-neutral padding replacement changed native behavior")
