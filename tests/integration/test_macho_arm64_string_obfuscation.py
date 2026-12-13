"""Verify referenced strings stay intact on native ARM64 Mach-O."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.core.engine import MorphEngine
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.codesign import CodeSigner
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _build_fixture(tmp_path: Path) -> Path:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native ARM64 Mach-O integration test")

    source = tmp_path / "macho_arm64_string.c"
    source.write_text(
        "#include <stdio.h>\n"
        '__attribute__((used)) static const char evidence[] = "macho-arm64-string-evidence";\n'
        "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
        'int main(void) { puts("hello"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="ascii",
    )
    original = tmp_path / "macho_arm64_string"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", original, source],
        check=True,
        text=True,
        timeout=30,
    )
    return original


@pytest.mark.integration
def test_macho_arm64_string_obfuscation_preserves_native_observables(tmp_path: Path) -> None:
    original = _build_fixture(tmp_path)
    protected = tmp_path / "macho_arm64_string_obfuscated"
    original_result = run_command([original], capture_output=True, text=True, timeout=30)

    with MorphEngine(config={"seed": 1337}) as engine:
        engine.load_binary(original).analyze("aa")
        engine.add_mutation(
            StringObfuscationPass({"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100})
        )
        result = engine.run()
        engine.save(protected)

    obfuscated_result = run_command([protected], capture_output=True, text=True, timeout=30)
    pass_result = result["pass_results"]["StringObfuscation"]
    original_bytes = original.read_bytes()
    protected_bytes = protected.read_bytes()
    checks = {
        "string_mutated": pass_result["mutations_applied"] >= 1,
        "target_string_obfuscated": b"macho-arm64-string-evidence" not in protected_bytes,
        "referenced_string_preserved": b"hello" in protected_bytes,
        "original_contains_target": b"macho-arm64-string-evidence" in original_bytes,
        "output_signature_valid": CodeSigner().verify(protected),
        "native_observables_match": (
            original_result.returncode,
            original_result.stdout,
            original_result.stderr,
        )
        == (obfuscated_result.returncode, obfuscated_result.stdout, obfuscated_result.stderr)
        == (0, "hello\n", ""),
    }
    expect(all(checks.values()), checks)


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


@pytest.mark.integration
def test_macho_arm64_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    before = binary_path.read_bytes()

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
