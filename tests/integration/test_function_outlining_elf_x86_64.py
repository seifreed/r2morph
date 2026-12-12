"""Native semantic evidence for ELF x86-64 FunctionOutlining."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_elf_x86_64.s"
_EXPECTED_EXIT_CODE = 42


def _build_fixture(tmp_path: Path, compiler: str, *, relocatable: bool = False) -> Path:
    output = tmp_path / ("function_outlining_elf_x86_64.o" if relocatable else "function_outlining_elf_x86_64")
    command = (
        [compiler, "-c"]
        if relocatable
        else [
            compiler,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
        ]
    )
    command.extend([str(_FIXTURE), "-o", str(output)])
    built = run_command(command, text=True, timeout=30)
    expect(built.returncode == 0, f"failed to build ELF x86-64 fixture: {built.stderr}")
    return output


def _require_native_linux() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("FunctionOutlining ELF x86-64 execution proof requires native Linux x86-64")
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("FunctionOutlining ELF x86-64 proof requires a C/assembler toolchain")
    return compiler


@pytest.mark.integration
def test_elf_x86_64_function_outlining_preserves_native_result(tmp_path: Path) -> None:
    compiler = _require_native_linux()
    binary_path = _build_fixture(tmp_path, compiler)
    before_bytes = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = FunctionOutliningPass({"probability": 1.0, "min_chunks": 3, "max_chunks": 3, "seed": 31}).apply(binary)

    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["chunks_relocated"] > 0, f"ELF x86-64 FunctionOutlining relocated no chunks: {result!r}")
    expect(binary_path.read_bytes() != before_bytes, "ELF x86-64 FunctionOutlining did not change fixture")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_EXPECTED_EXIT_CODE, "", ""),
        f"ELF x86-64 FunctionOutlining changed native result: {original=}, {mutated=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_function_outlining_rolls_back_rejected_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler = _require_native_linux()
    binary_path = _build_fixture(tmp_path, compiler)
    before_bytes = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes
        addresses_rejected: set[int] = set()
        rejected_any = False

        def partially_reject_first_write(address: int, payload: bytes) -> bool:
            nonlocal rejected_any
            if address not in addresses_rejected:
                rejected_any = True
                addresses_rejected.add(address)
                if payload:
                    real_write_bytes(address, payload[:1])
                return False
            addresses_rejected.remove(address)
            return real_write_bytes(address, payload)

        monkeypatch.setattr(binary, "write_bytes", partially_reject_first_write)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "min_chunks": 2, "max_chunks": 2, "seed": 31})
        result = mutation_pass.apply(binary)

    after = run_command([binary_path], text=True, timeout=30)
    expect(rejected_any, "FunctionOutlining did not attempt a relocation write")
    expect(result["chunks_relocated"] == 0, f"FunctionOutlining accepted a rejected partial write: {result!r}")
    expect(binary_path.read_bytes() == before_bytes, "FunctionOutlining failed to restore all partial writes")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (after.returncode, after.stdout, after.stderr)
        == (_EXPECTED_EXIT_CODE, "", ""),
        f"FunctionOutlining rollback changed native execution: {original=}, {after=}, {result=}",
    )


@pytest.mark.integration
def test_elf_x86_64_function_outlining_rejects_relocatable_object_without_writes(tmp_path: Path) -> None:
    compiler = _require_native_linux()
    binary_path = _build_fixture(tmp_path, compiler, relocatable=True)
    before_bytes = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = FunctionOutliningPass({"probability": 1.0, "seed": 31}).apply(binary)

    expect(result["chunks_relocated"] == 0, f"FunctionOutlining accepted ELF ET_REL: {result!r}")
    expect(binary_path.read_bytes() == before_bytes, "unsupported ELF ET_REL input was modified")
