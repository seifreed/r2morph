"""Native transaction evidence for StackStrings on Mach-O x86-64."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.platform.codesign import CodeSigner
from tests.integration.test_macho_x86_64_native import (
    _build_x86_64_macho_with_stack_cave,
    _execute_x86_64_macho,
    _require_x86_64_macho_native,
)
from tests.utils.assertions import expect


def _mutation_pass() -> StackStringsPass:
    return StackStringsPass({"probability": 1.0, "max_strings": 1, "encoding": "xor_single", "interleave_junk": False})


def _build_and_copy_fixture(tmp_path: Path) -> tuple[Path, Path, tuple[int, str, str]]:
    _require_x86_64_macho_native()
    original = _build_x86_64_macho_with_stack_cave(tmp_path)
    target = tmp_path / "macho_x86_64_stack_strings_transaction"
    shutil.copy2(original, target)
    baseline = _execute_x86_64_macho(original)
    expect(baseline == (0, "stack-macho-native-evidence\n", ""), baseline)
    return original, target, baseline


@pytest.mark.integration
def test_macho_x86_64_stack_strings_preserves_native_observables(tmp_path: Path) -> None:
    _original, binary_path, baseline = _build_and_copy_fixture(tmp_path)
    randomness.seed(1337)
    mutation_pass = _mutation_pass()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    signer = CodeSigner()
    signed = signer.sign(binary_path, adhoc=True)
    rewritten_image = binary_path.read_bytes()
    records = [record.to_dict() for record in mutation_pass.get_records()]
    checks = {
        "one stack-string rewrite was installed": result["strings_transformed"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].get("mutation_kind") == "stack_strings",
        "plaintext literal is absent from the rewritten image": (
            b"stack-macho-native-evidence\x00" not in rewritten_image
        ),
        "rewritten image has a valid ad-hoc signature": signed and signer.verify(binary_path),
        "native exit code and output are unchanged": _execute_x86_64_macho(binary_path) == baseline,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_x86_64_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho_with_stack_cave(tmp_path)
    original_image = binary_path.read_bytes()
    baseline = _execute_x86_64_macho(binary_path)
    mutation_pass = StackStringsPass(
        {"probability": 0.0, "max_strings": 1, "encoding": "xor_single", "interleave_junk": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_found"] >= 1 and result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O x86-64 pass recorded a rewrite")
    expect(binary_path.read_bytes() == original_image, "probability-zero Mach-O x86-64 changed the full image")
    expect(_execute_x86_64_macho(binary_path) == baseline, "probability-zero Mach-O x86-64 changed behavior")


@pytest.mark.integration
def test_macho_x86_64_stack_strings_rejects_unsupported_reference_without_writes(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho_with_stack_cave(tmp_path)
    original_image = binary_path.read_bytes()
    baseline = _execute_x86_64_macho(binary_path)
    mutation_pass = _mutation_pass()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        with (
            patch("r2morph.mutations.stack_strings._find_string_reference", return_value=None),
            patch.object(binary, "write_bytes", wraps=binary.write_bytes) as write_bytes,
        ):
            result = mutation_pass.apply(binary)
            binary.save()

    expect(result["strings_found"] >= 1 and result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "unsupported Mach-O x86-64 reference emitted a record")
    expect(write_bytes.call_count == 0, "unsupported Mach-O x86-64 reference attempted a write")
    expect(binary_path.read_bytes() == original_image, "unsupported Mach-O x86-64 reference changed the image")
    expect(_execute_x86_64_macho(binary_path) == baseline, "unsupported Mach-O x86-64 reference changed behavior")


@pytest.mark.integration
def test_macho_x86_64_stack_strings_partial_write_restores_full_image(tmp_path: Path) -> None:
    _original, binary_path, baseline = _build_and_copy_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    randomness.seed(1337)
    mutation_pass = _mutation_pass()
    write_attempted = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal write_attempted
            previous = binary.read_bytes(address, len(data))
            if not write_attempted and data != previous:
                write_attempted = True
                expect(len(data) > 1, f"Mach-O x86-64 write cannot be split safely: {data!r}")
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        binary.write_bytes = partial_write  # type: ignore[method-assign]
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempted, {"message": "partial-write injection was not reached", "result": result})
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained a Mach-O x86-64 record")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == baseline, "partial-write rollback changed native behavior")


@pytest.mark.integration
def test_macho_x86_64_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _original, binary_path, baseline = _build_and_copy_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    randomness.seed(1337)
    validations: list[dict[str, object]] = []
    mutation_pass = _mutation_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, {"message": "configured validator was not reached", "result": result})
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained a Mach-O x86-64 record")
    expect(binary_path.read_bytes() == original_image, "validation rejection changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == baseline, "validation rejection changed native behavior")


@pytest.mark.integration
def test_macho_x86_64_stack_strings_validator_exception_restores_full_image(tmp_path: Path) -> None:
    _original, binary_path, baseline = _build_and_copy_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    randomness.seed(1337)
    validations: list[dict[str, object]] = []

    def fail_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validations.append(record)
        raise RuntimeError("injected Mach-O x86-64 StackStrings validation error")

    mutation_pass = _mutation_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations and result["strings_transformed"] == 0, {"validations": validations, "result": result})
    expect(not mutation_pass.get_records(), "validation exception retained a Mach-O x86-64 record")
    expect(binary_path.read_bytes() == original_image, "validation exception changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == baseline, "validation exception changed native behavior")
