"""Native Apple Silicon evidence for Mach-O ARM64 anti-disassembly."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_macho_arm64.s"
_INPUTS = (-20, 0, 9, 10, 17, 42)
_ORIGINAL_PAIR = bytes.fromhex("1f2003d51f2003d5")
_DECOY = bytes.fromhex("02000014c0035fd6")


def _require_native_arm64_macho() -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")


def _build_fixture(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("native Mach-O ARM64 anti-disassembly fixture requires clang")

    harness = tmp_path / "anti_disassembly_macho_arm64_main.c"
    harness.write_text(
        "#include <stdio.h>\n"
        "int anti_disasm_leaf(int value);\n"
        "int main(void) {\n"
        "  static const int values[] = {-20, 0, 9, 10, 17, 42};\n"
        "  for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)\n"
        '    printf("%d\\n", anti_disasm_leaf(values[i]));\n'
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary = tmp_path / "anti_disassembly_macho_arm64_native"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", binary, harness, _FIXTURE],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(
        function for function in binary.get_functions() if function.get("name", "").endswith("anti_disasm_leaf")
    )


def _sign_and_check_execution(binary: Path, expected: tuple[int, str, str]) -> None:
    signed = CodeSigner().sign(binary, adhoc=True)
    expect(signed and CodeSigner().verify(binary), "Mach-O ARM64 ad-hoc signature did not verify")
    expect(_execute(binary) == expected, "Mach-O ARM64 native output changed")


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_preserves_native_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _require_native_arm64_macho()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    expect(original == (0, "\n".join(str(value + 3) for value in _INPUTS) + "\n", ""))

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["total_injections"] == 1, f"native Mach-O ARM64 anti-disassembly did not inject: {result!r}")
    expect(len(records) == 1, f"expected one bounded Mach-O ARM64 decoy write: {records!r}")
    expect(records[0].original_bytes == _ORIGINAL_PAIR.hex(), "mutation record lost the original NOP pair")
    expect(records[0].mutated_bytes == _DECOY.hex(), "unexpected ARM64 anti-disassembly encoding")
    expect(binary_path.read_bytes() != original_image, "successful Mach-O ARM64 injection did not change the image")
    _sign_and_check_execution(binary_path, original)


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_arm64_macho()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    expect(original[0] == 0, f"original Mach-O ARM64 fixture failed: {original!r}")

    mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected an ARM64 decoy: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O ARM64 anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O ARM64 image")
    _sign_and_check_execution(binary_path, original)


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_validation_rejection_rolls_back_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_arm64_macho()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    expect(original[0] == 0, f"original Mach-O ARM64 fixture failed: {original!r}")
    validation_calls: list[dict[str, Any]] = []

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validation rejection did not exercise an ARM64 injection")
    expect(result["total_injections"] == 0, f"rejected ARM64 injections were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained Mach-O ARM64 records")
    expect(binary_path.read_bytes() == original_image, "validation rejection did not restore the full Mach-O image")
    _sign_and_check_execution(binary_path, original)


@pytest.mark.integration
def test_macho_arm64_anti_disassembly_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_arm64_macho()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    expect(original[0] == 0, f"original Mach-O ARM64 fixture failed: {original!r}")
    write_state: dict[str, Any] = {}

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _target_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                expect(len(data) == len(_DECOY), f"unexpected ARM64 decoy size: {data.hex()}")
                write_state.update(address=address, data=bytes(data))
                expect(original_write(address, data[:4]), "could not inject the partial ARM64 decoy write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state, "fixture did not exercise a partial ARM64 decoy write")
    expect(result["total_injections"] == 0, f"partial ARM64 decoy write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained Mach-O ARM64 records")
    expect(binary_path.read_bytes() == original_image, "partial write did not restore the full Mach-O ARM64 image")
    _sign_and_check_execution(binary_path, original)
