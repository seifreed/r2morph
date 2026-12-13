"""Native Linux x86-32 evidence for constant unfolding behavior and rollback."""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_INPUTS = (0, 1, 7, 40)
_MIN_PARTIAL_WRITE_SIZE = 2
_REQUIRE_NATIVE_X86_32_ENV = "R2MORPH_REQUIRE_NATIVE_ELF_X86_32"


def _require_native_linux_x86_32() -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-32 execution requires Linux x86-64 compatibility support")


@pytest.fixture(autouse=True)
def _require_native_x86_32_runtime_when_requested() -> None:
    if os.environ.get(_REQUIRE_NATIVE_X86_32_ENV) != "1":
        return
    native_compat_host = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
    if not native_compat_host:
        pytest.fail("the ELF x86-32 evidence job requires native Linux x86-64 compatibility execution")


def _build_fixture(tmp_path: Path) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        pytest.skip("clang or gcc is required for the ELF x86-32 fixture")

    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    source = tmp_path / "constant_unfolding_inputs.S"
    binary_path = tmp_path / "constant_unfolding_inputs"
    checks = "".join(
        f"    movl ${value}, %ecx\n    call compute\n    cmpl ${value + 2}, %eax\n    jne fail\n" for value in _INPUTS
    )
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        f"{checks}"
        "    movl $42, %ebx\n"
        "    jmp exit\n"
        "fail:\n"
        "    movl $99, %ebx\n"
        "exit:\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".type compute,@function\n"
        "compute:\n"
        "    movl $0, %eax\n"
        "    addl %ecx, %eax\n"
        "    addl $2, %eax\n"
        "    ret\n"
        ".size compute, .-compute\n",
        encoding="ascii",
    )
    run_command(
        [
            compiler,
            *target_flags,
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
    )
    return binary_path


def _execute(binary_path: Path):
    return run_command([binary_path], text=True, timeout=30)


def _new_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": probability,
            "max_unfolds_per_function": 1,
            "seed": 20261213,
        }
    )


@pytest.mark.integration
def test_elf_x86_32_constant_unfolding_preserves_multiple_native_inputs(tmp_path: Path) -> None:
    _require_native_linux_x86_32()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    expect((original.returncode, original.stdout, original.stderr) == (42, "", ""))

    mutation_pass = _new_pass()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = _execute(binary_path)
    expect(
        result["mutations_applied"] > 0 and binary_path.read_bytes() != original_image,
        f"constant unfolding did not change the ELF x86-32 fixture: {result!r}",
    )
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        f"constant unfolding changed one or more native inputs {_INPUTS}: {original!r} -> {mutated!r}",
    )


@pytest.mark.integration
def test_elf_x86_32_constant_unfolding_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_native_linux_x86_32()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)

    mutation_pass = _new_pass(probability=0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied constant unfolding: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained constant-unfolding records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        "probability=0 changed native ELF x86-32 output",
    )


@pytest.mark.integration
def test_elf_x86_32_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_native_linux_x86_32()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    partial_write_injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        compute = next(function for function in binary.get_functions() if function.get("name", "").endswith("compute"))
        monkeypatch.setattr(binary, "get_functions", lambda: [compute])
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_injected
            if not partial_write_injected:
                partial_write_injected = True
                expect(
                    len(data) >= _MIN_PARTIAL_WRITE_SIZE,
                    "constant-unfold replacement was too short to partially write",
                )
                expect(real_write_bytes(address, data[:1]), "could not inject partial ELF x86-32 write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_injected, "the fixture did not attempt an ELF x86-32 replacement write")
    expect(result["mutations_applied"] == 0, f"partial ELF x86-32 write was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write failed to restore the complete ELF image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        f"partial-write rollback changed native output: {original!r} -> {after!r}",
    )


@pytest.mark.integration
def test_elf_x86_32_constant_unfolding_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_native_linux_x86_32()
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute(binary_path)
    validation_calls = 0

    class RejectMutation:
        def capture_structural_baseline(self, _binary: Binary, _function_address: int) -> dict[str, object]:
            return {}

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            nonlocal validation_calls
            validation_calls += 1
            return SimpleNamespace(passed=False)

    mutation_pass = _new_pass()
    mutation_pass._validation_manager = RejectMutation()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls > 0, "validator did not inspect any constant-unfolding mutation")
    expect(result["mutations_applied"] == 0, f"validator-rejected unfold was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained mutation records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the complete ELF image")
    after = _execute(binary_path)
    expect(
        (after.returncode, after.stdout, after.stderr) == (original.returncode, original.stdout, original.stderr),
        f"validator rejection changed native output: {original!r} -> {after!r}",
    )
