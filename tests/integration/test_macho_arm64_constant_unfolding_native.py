"""Bounded native Mach-O ARM64 evidence for constant unfolding."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command

_VALUES = (0, 1, 2, 17, 41, 0x7FFFFFFF, 0xFFFFFFFF)
_SEED = 20261213


def _require_native_macos_arm64() -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native Mach-O ARM64 execution requires an Apple Silicon macOS host")


def _build_fixture(directory: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required to build the Mach-O ARM64 fixture")
    values = ", ".join(f"0x{value:08x}U" for value in _VALUES)
    source = directory / "constant_unfolding_macho_arm64.c"
    source.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "__attribute__((noinline)) static uint32_t transform(uint32_t value) {\n"
        "  uint32_t zero;\n"
        '  __asm__ volatile("mov %w0, #0" : "=r"(zero));\n'
        "  return value + zero;\n"
        "}\n"
        f"int main(void) {{ const uint32_t values[] = {{{values}}};\n"
        "  for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)\n"
        '    printf("%u\\n", transform(values[i]));\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    target = directory / "constant_unfolding_macho_arm64"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", target, source],
        check=True,
        text=True,
        timeout=30,
    )
    return target


def _execute(target: Path) -> Any:
    return run_command([target], text=True, timeout=30)


def _transform_function(binary: Binary) -> dict[str, Any]:
    matches = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("transform")]
    expect(len(matches) == 1, f"expected one transform function, found {matches!r}")
    return matches[0]


@pytest.mark.integration
def test_macho_arm64_constant_unfolding_preserves_native_outputs_across_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    target = _build_fixture(tmp_path)
    original = _execute(target)
    expected_stdout = "".join(f"{value}\n" for value in _VALUES)
    expect(
        (original.returncode, original.stdout, original.stderr) == (0, expected_stdout, ""),
        f"original Mach-O ARM64 fixture produced unexpected output: {original!r}",
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = ConstantUnfoldingPass({"probability": 1.0, "max_unfolds_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(CodeSigner().sign(target, adhoc=True), "failed to ad-hoc sign mutated Mach-O ARM64 fixture")
    mutated = _execute(target)
    expect(
        result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes != records[0].mutated_bytes
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr),
        {
            "result": result,
            "record_count": len(records),
            "original": (original.returncode, original.stdout, original.stderr),
            "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
        },
    )


@pytest.mark.integration
def test_macho_arm64_constant_unfolding_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = ConstantUnfoldingPass({"probability": 0.0, "seed": _SEED}).apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied a Mach-O mutation: {result!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed bytes in the Mach-O image")


@pytest.mark.integration
def test_macho_arm64_constant_unfolding_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = ConstantUnfoldingPass({"probability": 1.0, "max_unfolds_per_function": 1, "seed": _SEED})
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)

    expect(len(validations) == 1, f"expected one rejected mutation, got {len(validations)}")
    expect(result["mutations_applied"] == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection left a mutation record")
    expect(target.read_bytes() == original_image, "validator rejection did not restore the full Mach-O image")
    original = _execute(target)
    expect(original.returncode == 0, f"original image did not execute after validator rollback: {original!r}")


@pytest.mark.integration
def test_macho_arm64_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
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
                expect(original_write(address, data[:1]), "could not inject the partial Mach-O write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ConstantUnfoldingPass({"probability": 1.0, "max_unfolds_per_function": 1, "seed": _SEED})
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not reach a constant-unfold write")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"partial write was recorded: {result!r}",
    )
    expect(target.read_bytes() == original_image, "partial-write rollback did not restore the full Mach-O image")
    original = _execute(target)
    expect(original.returncode == 0, f"original image did not execute after partial-write rollback: {original!r}")
