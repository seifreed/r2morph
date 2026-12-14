"""Native execution and transaction checks for the bounded PE x64 profile."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _pe_toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _build_fixture(tmp_path: Path, compiler: str) -> Path:
    source = tmp_path / "polymorphic_engine_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) cell = cell * 3U + 2U;\n"
        "  else cell = cell / 2U;\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        "  return (int)(cell ^ (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "polymorphic_engine_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path


def _run_pe(binary_path: Path, runtime: str | None) -> Any:
    command = [str(binary_path)] if runtime is None else [runtime, str(binary_path)]
    return run_command(command, timeout=30)


def _single_substitution_config() -> dict[str, Any]:
    return {
        "seed": 20261205,
        "force_different": True,
        "max_iterations": 3,
        "enable_pattern_substitution": False,
        "enable_dead_code": False,
        "enable_reordering": False,
        "enable_flattening": False,
        "enable_virtualization": False,
        "enable_string_obfuscation": False,
    }


def test_native_pe_x86_64_polymorphic_engine_preserves_execution(tmp_path: Path) -> None:
    """The tested profile composes only instruction substitution on one PE fixture."""
    compiler, runtime = _pe_toolchain()
    binary_path = _build_fixture(tmp_path, compiler)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "generated PE fixture did not execute successfully")
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PolymorphicEnginePass(_single_substitution_config())
        result = mutation_pass.apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE polymorphic engine made no change: {result!r}")
    expect(binary_path.read_bytes() != original_image, "PE polymorphic engine did not change the fixture")
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE checksum or layout is invalid")

    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"PE polymorphic engine changed native execution: {original=}, {mutated=}, {result=}",
    )
    if runtime is None:
        expect(mutated.stderr == original.stderr, "native Windows PE polymorphism changed stderr")


def test_native_pe_x86_64_polymorphic_engine_disabled_stages_are_full_image_noop(tmp_path: Path) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_fixture(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "generated PE fixture is invalid")
    original_image = binary_path.read_bytes()
    config = {
        "seed": 20261205,
        "max_iterations": 3,
        "enable_substitution": False,
        "enable_pattern_substitution": False,
        "enable_dead_code": False,
        "enable_reordering": False,
        "enable_flattening": False,
        "enable_virtualization": False,
        "enable_string_obfuscation": False,
        "enable_mobility": False,
        "enable_outlining": False,
    }

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PolymorphicEnginePass(config)
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"disabled PE polymorphic stages reported mutations: {result!r}")
    expect(not mutation_pass.get_records(), "disabled PE polymorphic stages retained mutation records")
    expect(binary_path.read_bytes() == original_image, "disabled PE polymorphic stages changed the full image")


def test_native_pe_x86_64_polymorphic_engine_child_rejection_keeps_image_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_fixture(tmp_path, compiler)
    original_image = binary_path.read_bytes()
    calls = 0

    def reject_unsupported_layout(self: InstructionSubstitutionPass, _binary: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"success": True, "mutations_applied": 0, "reason": "unsupported layout"}

    monkeypatch.setattr(InstructionSubstitutionPass, "apply", reject_unsupported_layout)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PolymorphicEnginePass(_single_substitution_config())
        result = mutation_pass.apply(binary)

    expect(calls == 1, "PE polymorphic engine did not attempt the enabled substitution stage")
    expect(result["mutations_applied"] == 0, f"rejected PE layout reported mutations: {result!r}")
    expect(not mutation_pass.get_records(), "rejected PE layout retained mutation records")
    expect(binary_path.read_bytes() == original_image, "rejected PE layout changed the complete image")


def test_native_pe_x86_64_polymorphic_engine_partial_write_failure_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiler, _runtime = _pe_toolchain()
    binary_path = _build_fixture(tmp_path, compiler)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "generated PE fixture is invalid")
    original_image = binary_path.read_bytes()
    calls = 0

    def fail_after_partial_write(self: InstructionSubstitutionPass, _binary: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        with binary_path.open("r+b") as stream:
            stream.seek(0x20)
            stream.write(b"\xff")
        raise RuntimeError("injected PE polymorphic child write failure")

    monkeypatch.setattr(InstructionSubstitutionPass, "apply", fail_after_partial_write)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PolymorphicEnginePass(_single_substitution_config())
        with pytest.raises(RuntimeError, match="injected PE polymorphic child write failure"):
            mutation_pass.apply(binary)

    expect(calls == 1, "PE polymorphic engine did not reach the enabled substitution stage")
    expect(binary_path.read_bytes() == original_image, "child write failure did not restore the full PE image")
    expect(not mutation_pass.get_records(), "failed PE polymorphic operation retained mutation records")
    expect(handler.validate_integrity()[0], "rollback did not restore a valid PE image")
