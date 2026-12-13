"""Native Linux AArch64 evidence for constant-unfolding behavior and rollback."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_VALUES = (0, 1, 2, 17, 41)
_SEED = 20261213
_MIN_PARTIAL_WRITE_SIZE = 4


def _require_native_linux_aarch64() -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"aarch64", "arm64"}:
        pytest.skip("native ELF AArch64 execution requires a Linux ARM64 host")


def _build_fixture(directory: Path) -> Path:
    source = directory / "constant_unfolding_elf_aarch64.S"
    object_file = directory / "constant_unfolding_elf_aarch64.o"
    binary_path = directory / "constant_unfolding_elf_aarch64"
    checks = "".join(
        f"    mov w0, #{value}\n    bl transform\n    cmp w0, #{value}\n    b.ne fail\n" for value in _VALUES
    )
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        f"{checks}"
        "    mov w0, #42\n"
        "    b exit\n"
        "fail:\n"
        "    mov w0, #99\n"
        "exit:\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n"
        ".global transform\n"
        ".type transform,%function\n"
        "transform:\n"
        "    mov w1, #0\n"
        "    add w0, w0, w1\n"
        "    .rept 8\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size transform, .-transform\n",
        encoding="ascii",
    )

    cross_compiler = shutil.which("aarch64-linux-gnu-gcc")
    if cross_compiler:
        run_command(
            [
                cross_compiler,
                "-nostdlib",
                "-static",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary_path,
                source,
            ],
            check=True,
            text=True,
            timeout=30,
        )
        return binary_path

    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("AArch64 ELF fixture requires aarch64-linux-gnu-gcc or clang and ld.lld")
    run_command(
        [clang, "--target=aarch64-linux-gnu", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
        timeout=30,
    )
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", str(object_file), "-o", str(binary_path)],
        check=True,
        text=True,
        timeout=30,
    )
    return binary_path


def _execute(binary_path: Path):
    return run_command([binary_path], text=True, timeout=30)


def _transform_function(binary: Binary) -> dict[str, Any]:
    matches = [function for function in binary.get_functions() if str(function.get("name", "")).endswith("transform")]
    expect(len(matches) == 1, f"expected one transform function, found {matches!r}")
    return matches[0]


def _new_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": probability,
            "max_unfolds_per_function": 1,
            "seed": _SEED,
        }
    )


@pytest.mark.integration
def test_elf_aarch64_constant_unfolding_preserves_native_outputs_across_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_linux_aarch64()
    binary_path = _build_fixture(tmp_path)
    original = _execute(binary_path)
    expect(
        (original.returncode, original.stdout, original.stderr) == (42, "", ""),
        f"original ELF AArch64 fixture produced unexpected output: {original!r}",
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = _new_pass()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = _execute(binary_path)
    expect(
        result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].original_bytes != records[0].mutated_bytes
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr),
        {
            "inputs": _VALUES,
            "result": result,
            "record_count": len(records),
            "original": (original.returncode, original.stdout, original.stderr),
            "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
        },
    )


@pytest.mark.integration
def test_elf_aarch64_constant_unfolding_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_native_linux_aarch64()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)

    mutation_pass = _new_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied constant unfolding: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained constant-unfolding records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF AArch64 image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        "probability=0 changed native ELF AArch64 output",
    )


@pytest.mark.integration
def test_elf_aarch64_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_linux_aarch64()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    write_state: dict[str, object] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                expect(
                    len(data) >= _MIN_PARTIAL_WRITE_SIZE,
                    "constant-unfold replacement was too short to partially write",
                )
                write_state["address"] = address
                expect(original_write(address, data[:1]), "could not inject the partial ELF AArch64 write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass()
        result = mutation_pass.apply(binary)

    expect(write_state, "the fixture did not attempt an ELF AArch64 replacement write")
    expect(result["mutations_applied"] == 0, f"partial ELF AArch64 write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the complete ELF image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        f"partial-write rollback changed native output: {original!r} -> {after!r}",
    )


@pytest.mark.integration
def test_elf_aarch64_constant_unfolding_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_linux_aarch64()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    validations: list[dict[str, Any]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        function = _transform_function(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = _new_pass()
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)

    expect(len(validations) == 1, f"expected one rejected mutation, got {len(validations)}")
    expect(result["mutations_applied"] == 0, f"validator-rejected unfold was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained mutation records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the complete ELF AArch64 image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        f"validator rejection changed native output: {original!r} -> {after!r}",
    )
