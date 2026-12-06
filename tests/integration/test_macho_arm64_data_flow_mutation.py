"""Native ARM64 Mach-O evidence for liveness-guided register substitution."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.platform.codesign import CodeSigner
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _build_macho(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native ARM64 Mach-O integration test")
    source = tmp_path / "macho_arm64_data_flow.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        '    __asm__ volatile("mov x9, %0\\n\\tadd %0, %0, #7" : "+r"(value) : : "x9", "cc");\n'
        "    return value;\n"
        "}\n"
        'int main(void) { puts("hello"); return transform(35) == 42 ? 0 : 1; }\n',
        encoding="ascii",
    )
    binary = tmp_path / "macho_arm64_data_flow"
    run_command(
        [clang, "-arch", "arm64", "-O0", "-fno-inline", "-o", binary, source], check=True, text=True, timeout=30
    )
    return binary


@pytest.mark.integration
def test_macho_arm64_data_flow_mutation_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")

    original = _build_macho(tmp_path)
    protected = tmp_path / "macho_arm64_data_flow_mutated"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206}).apply(
            binary
        )
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)

    def run(path: Path):
        return run_command([path], capture_output=True, check=False, text=True, timeout=30)

    before, after = run(original), run(protected)
    expect(
        result["mutations_applied"] > 0
        and original.read_bytes() != protected.read_bytes()
        and signed
        and CodeSigner().verify(protected)
        and (before.returncode, before.stdout, before.stderr)
        == (after.returncode, after.stdout, after.stderr)
        == (0, "hello\n", ""),
        f"mutation={result}, signed={signed}, before={(before.returncode, before.stdout, before.stderr)}, "
        f"after={(after.returncode, after.stdout, after.stderr)}",
    )
