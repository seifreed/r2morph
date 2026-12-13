"""Native ARM64 Mach-O evidence for liveness-guided register substitution."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.platform.codesign import CodeSigner
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command


def _require_native_macos_arm64() -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native ARM64 Mach-O execution requires an Apple Silicon macOS host")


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
        [clang, "-arch", "arm64", "-O2", "-fno-inline", "-o", binary, source], check=True, text=True, timeout=30
    )
    return binary


@pytest.mark.integration
def test_macho_arm64_data_flow_mutation_preserves_native_observables(tmp_path: Path) -> None:
    _require_native_macos_arm64()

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


@pytest.mark.integration
def test_macho_arm64_data_flow_mutation_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    binary_path = _build_macho(tmp_path)
    original_image = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 5, "seed": 20261206})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied data-flow changes: {result!r}")
    expect(not mutation.get_records(), "probability=0 produced data-flow mutation records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_data_flow_mutation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_macos_arm64()
    binary_path = _build_macho(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(original_write(address, data[: len(data) // 2]), "could not inject partial Mach-O data-flow write")
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206})
        result = mutation.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach a data-flow write")
    expect(result["mutations_applied"] == 0, f"partial data-flow write was accepted: {result!r}")
    expect(not mutation.get_records(), "partial-write rollback retained data-flow records")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")


@pytest.mark.integration
def test_macho_arm64_data_flow_mutation_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_macos_arm64()
    original_path = _build_macho(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-arm64-data-flow-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []
    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206})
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
    expect(result["mutations_applied"] == 0, f"validator-rejected data-flow change was counted: {result!r}")
    expect(not mutation.get_records(), "validator rejection retained data-flow records")
    expect(working_path.read_bytes() == original_image, "validator rejection did not restore the full image")
    expect(session.cleanup(), "Mach-O ARM64 data-flow validation session cleanup failed")
