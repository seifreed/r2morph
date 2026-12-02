"""Native ARM64 Mach-O regression for dead-code injection."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.platform.codesign import CodeSigner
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
