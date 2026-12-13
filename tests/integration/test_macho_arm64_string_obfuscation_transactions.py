"""Native transaction checks for bounded Mach-O ARM64 string obfuscation."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _build_fixture(tmp_path: Path) -> Path:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native ARM64 Mach-O integration test")

    source = tmp_path / "macho_arm64_string_transaction.c"
    source.write_text(
        "#include <stdio.h>\n"
        '__attribute__((used)) static const char evidence[] = "macho-arm64-string-evidence";\n'
        "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
        'int main(void) { puts("hello"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="ascii",
    )
    binary = tmp_path / "macho_arm64_string_transaction"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_macho_arm64_string_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    before = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass({"probability": 0.0, "seed": 1337}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(binary_path.read_bytes() == before, "probability-zero string obfuscation changed the image")


@pytest.mark.integration
def test_macho_arm64_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    before = binary_path.read_bytes()
    original_result = _execute(binary_path)
    partial_writes: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if data != current:
                partial_writes.append(address)
                count = max(1, len(data) // 2)
                write_bytes(address, data[:count])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
        binary.save()

    expect(partial_writes, "the fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0, result)
    expect(binary_path.read_bytes() == before, "partial string write was not rolled back")
    expect(_execute(binary_path) == original_result == (0, "hello\n", ""))


@pytest.mark.integration
def test_macho_arm64_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    before = binary_path.read_bytes()
    original_result = _execute(binary_path)

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int | None) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, _mutation: dict[str, object]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(binary_path.read_bytes() == before, "validation rejection did not restore the full image")
    expect(_execute(binary_path) == original_result == (0, "hello\n", ""))
