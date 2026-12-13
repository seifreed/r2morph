"""Native ARM64 Mach-O regression for dead-code injection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.codesign import CodeSigner
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _build_macho_with_nop_padding(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    nop_sled = r"nop\n\t" * 15 + "nop"
    source = tmp_path / "macho_arm64_padding.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        f'    __asm__ volatile("{nop_sled}" ::: "memory");\n'
        "    return value + 1;\n"
        "}\n"
        'int main(void) { puts("hello"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_arm64_padding"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute_macho(binary: Path) -> tuple[int, str, str]:
    result = run_command([binary], capture_output=True, check=False, text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
def test_macho_arm64_dead_code_injection_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    original = _build_macho_with_nop_padding(tmp_path)
    protected = tmp_path / "macho_arm64_dead_code_injected"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        ).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    original_result = _execute_macho(original)
    injected_result = _execute_macho(protected)
    expect(
        result["mutations_applied"] > 0
        and protected.read_bytes() != original.read_bytes()
        and signed
        and CodeSigner().verify(protected)
        and original_result == injected_result == (0, "hello\n", ""),
        f"mutation={result}, signed={signed}, original={original_result}, injected={injected_result}",
    )


@pytest.mark.integration
def test_macho_arm64_dead_code_injection_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DeadCodeInjectionPass(
            {
                "probability": 0.0,
                "max_injections_per_function": 1,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        )
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied dead code: {result!r}")
    expect(not mutation.get_records(), "probability=0 produced dead-code mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    binary_path = _build_macho_with_nop_padding(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(
                original_write(address, data[: len(data) // 2]),
                "could not inject partial Mach-O dead-code write",
            )
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        )
        result = mutation.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach a dead-code write")
    expect(result["mutations_applied"] == 0, f"partial dead-code write was accepted: {result!r}")
    expect(not mutation.get_records(), "partial-write rollback retained dead-code records")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_dead_code_injection_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    original_path = _build_macho_with_nop_padding(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-dead-code-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []
    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DeadCodeInjectionPass(
            {
                "probability": 1.0,
                "max_injections_per_function": 1,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        )
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation.apply(binary)
        binary.save()

    expect(validations, "the fixture did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected dead code was counted: {result!r}")
    expect(not mutation.get_records(), "validator rejection retained dead-code records")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full image")
    expect(session.cleanup(), "Mach-O ARM64 dead-code validation session cleanup failed")
