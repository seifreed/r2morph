"""Bounded native Windows PE x86-64 checks for dead-code padding replacement."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_MIN_PARTIAL_WRITE_LENGTH = 2
_CONFIG = {
    "probability": 1.0,
    "max_injections_per_function": 1,
    "min_padding_size": 16,
    "code_complexity": "medium",
    "seed": 1338,
}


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


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    source = tmp_path / "dead_code_x86_64.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        '  __asm__ volatile(".rept 20\\n\\tnop\\n\\t.endr\\n\\t");\n'
        "  return value + 1;\n"
        "}\n"
        'int main(void) { printf("%d\\n", transform(41)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "dead_code_x86_64.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


def _new_pass(probability: float = 1.0) -> DeadCodeInjectionPass:
    return DeadCodeInjectionPass({**_CONFIG, "probability": probability})


def _prepare_image(path: Path) -> bytes:
    handler = PEHandler(path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE x86-64 image is invalid")
    return path.read_bytes()


def _transform_function(binary: Binary) -> dict[str, Any]:
    matches = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("transform")]
    expect(len(matches) == 1, f"expected one transform function, found {matches!r}")
    return matches[0]


@pytest.mark.integration
def test_pe_x86_64_dead_code_injection_replaces_padding_and_preserves_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = _prepare_image(binary_path)
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42")

    mutation_pass = _new_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] == 1, f"PE x86-64 padding was not replaced: {result!r}")
    expect(records and records[0].mutation_kind == "dead_code_injection", "mutation record is missing")
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE x86-64 image is invalid")
    expect(binary_path.read_bytes() != original_image, "successful padding replacement did not change image bytes")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"dead-code injection changed native PE output: {original!r} -> {mutated!r}",
    )


@pytest.mark.integration
def test_pe_x86_64_dead_code_injection_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, _runtime = _build_fixture(tmp_path)
    original_image = _prepare_image(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(probability=0.0)
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 replaced PE x86-64 padding: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE x86-64 mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete PE x86-64 image")


@pytest.mark.integration
def test_pe_x86_64_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = _prepare_image(binary_path)
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42")
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = _new_pass()
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                original_bytes = binary.read_bytes(address, len(data))
                if len(data) < _MIN_PARTIAL_WRITE_LENGTH:
                    return False
                write_state.update(address=address, original_bytes=original_bytes)
                expect(original_write(address, data[:1]), "could not inject the partial PE x86-64 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not attempt a PE x86-64 padding write")
    expect(result["mutations_applied"] == 0, f"partial PE x86-64 write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE x86-64 mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the complete PE x86-64 image")
    handler = PEHandler(binary_path)
    expect(handler.validate_integrity()[0], "partial-write rollback left the PE x86-64 image invalid")
    restored = _execute(binary_path, runtime)
    expect(
        (restored.returncode, restored.stdout) == (original.returncode, original.stdout),
        f"partial-write rollback changed PE x86-64 output: {original!r} -> {restored!r}",
    )
