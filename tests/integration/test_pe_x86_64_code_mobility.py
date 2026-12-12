"""Native PE x86-64 transactional evidence for CodeMobility."""

import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_CODE_CAVE_WRITE_INDEX = 1
_ENTRY_WRITE_INDEX = 2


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
    source = tmp_path / "code_mobility.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  value += 5;\n"
        "  value ^= 0x1234;\n"
        "  value += 7;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "_code_mobility_x86_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        'int main(void) { printf("%d\\n", transform(11)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "code_mobility.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


def _execute(path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _observables(result: subprocess.CompletedProcess[Any], runtime: str | None) -> tuple[Any, ...]:
    values = (result.returncode, result.stdout)
    # Wine emits host-side startup diagnostics on stderr; native Windows does not.
    return values if runtime is not None else (*values, result.stderr)


@pytest.mark.integration
def test_pe_x86_64_code_mobility_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass({"probability": 0.0, "seed": 20261203})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0, f"probability-zero CodeMobility moved blocks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero CodeMobility retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero CodeMobility changed the PE image")
    after = _execute(binary_path, runtime)
    expect(_observables(after, runtime) == _observables(original, runtime), "no-op changed native execution")


@pytest.mark.integration
def test_pe_x86_64_code_mobility_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"original PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass({"probability": 1.0, "seed": 20261203})
        original_write = binary.write_bytes
        mutation_writes: list[tuple[int, bytes]] = []
        pristine_ranges: dict[tuple[int, int], bytes] = {}
        partial_failure_injected = False

        def partial_entry_failure(address: int, data: bytes) -> bool:
            nonlocal partial_failure_injected
            key = (address, len(data))
            original_at_address = pristine_ranges.setdefault(key, binary.read_bytes(address, len(data)))
            if bytes(data) == original_at_address:
                return original_write(address, data)

            mutation_writes.append((address, bytes(data)))
            if len(mutation_writes) == _CODE_CAVE_WRITE_INDEX:
                return original_write(address, data)
            if len(mutation_writes) == _ENTRY_WRITE_INDEX:
                expect(original_write(address, data[:1]), "failed to create the requested partial PE write")
                partial_failure_injected = True
                return False
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_entry_failure)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_failure_injected, f"fixture did not reach a partial transaction write: {mutation_writes!r}")
    expect(
        len(mutation_writes) >= _ENTRY_WRITE_INDEX,
        f"fixture did not reach the entry write: {mutation_writes!r}",
    )
    expect(
        mutation_writes[_CODE_CAVE_WRITE_INDEX - 1][0] != mutation_writes[_ENTRY_WRITE_INDEX - 1][0]
        and len(mutation_writes[_ENTRY_WRITE_INDEX - 1][1]) > 1,
        f"fixture did not fail after writing the code cave and partially writing the entry: {mutation_writes!r}",
    )
    expect(result["blocks_moved"] == 0, f"failed CodeMobility transaction was counted: {result!r}")
    expect(not mutation_pass.get_records(), "failed CodeMobility transaction retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial CodeMobility write did not restore full image")
    after = _execute(binary_path, runtime)
    expect(_observables(after, runtime) == _observables(original, runtime), "rollback changed native execution")
