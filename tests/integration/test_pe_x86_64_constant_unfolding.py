"""Bounded native PE x86-64 evidence for constant unfolding."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command

_VALUES = (0, 1, 2, 17, 41, 0x7FFFFFFF, 0xFFFFFFFF)
_SEED = 20261213


def _pe_compiler() -> str:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    if compiler is None:
        pytest.skip("a PE x86-64 compiler is required")
    return compiler


def _pe_runtime() -> str | None:
    if platform.system() == "Windows":
        return None
    runtime = shutil.which("wine")
    if runtime is None:
        pytest.skip("Wine is required to execute the PE x86-64 fixture")
    return runtime


def _build_fixture(directory: Path) -> Path:
    compiler = _pe_compiler()
    source = directory / "constant_unfolding_pe_x64.c"
    values = ", ".join(f"0x{value:08x}U" for value in _VALUES)
    source.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "__attribute__((noinline)) static uint32_t transform(uint32_t value) {\n"
        "  uint32_t zero;\n"
        '  __asm__ volatile("movl $0, %0" : "=r"(zero));\n'
        "  return value + zero;\n"
        "}\n"
        f"int main(void) {{ const uint32_t values[] = {{{values}}};\n"
        "  for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)\n"
        '    printf("%u\\n", transform(values[i]));\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    target = directory / "constant_unfolding_pe_x64.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", target, source], check=True, timeout=30)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "compiled PE fixture is invalid")
    return target


def _execute(target: Path, runtime: str | None) -> Any:
    command = [target] if runtime is None else [runtime, target]
    return run_command(command, text=True, timeout=60)


def _transform_function(binary: Binary) -> dict[str, Any]:
    matches = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("transform")]
    expect(len(matches) == 1, f"expected one transform function, found {matches!r}")
    return matches[0]


@pytest.mark.integration
def test_pe_x86_64_constant_unfolding_matches_native_outputs_across_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = _pe_runtime()
    target = _build_fixture(tmp_path)
    original = _execute(target, runtime)
    expect(original.returncode == 0, f"original PE fixture failed: {original!r}")

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = ConstantUnfoldingPass({"probability": 1.0, "max_unfolds_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE image failed integrity checks")
    mutated = _execute(target, runtime)
    expect(
        result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes != records[0].mutated_bytes
        and (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        {
            "result": result,
            "record_count": len(records),
            "record_bytes_differ": bool(records and records[0].original_bytes != records[0].mutated_bytes),
            "original": (original.returncode, original.stdout),
            "mutated": (mutated.returncode, mutated.stdout),
        },
    )


@pytest.mark.integration
def test_pe_x86_64_constant_unfolding_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = ConstantUnfoldingPass({"probability": 0.0, "seed": _SEED}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied a PE mutation: {result!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed bytes in the PE image")


@pytest.mark.integration
def test_pe_x86_64_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    write_state: dict[str, Any] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                write_state["address"] = address
                expect(original_write(address, data[:1]), "could not inject the partial PE write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ConstantUnfoldingPass({"probability": 1.0, "max_unfolds_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not reach a constant-unfold write")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"partial write was recorded: {result!r}"
    )
    expect(target.read_bytes() == original_image, "partial-write rollback did not restore the full PE image")
    expect(PEHandler(target).validate_integrity()[0], "partial-write rollback left the PE image invalid")
