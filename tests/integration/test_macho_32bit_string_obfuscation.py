"""Verify structural string mutation in 32-bit Mach-O object fixtures."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_CASES = {
    "macho_x86_string_obfuscation.o": {
        "target_string": b"macho-x86-string-evidence",
        "architecture": ("x86", 32, "MACH0", "386"),
        "sha256": "0d27ae6398521d8cca8a67491db49660744320c95a2edfe513f00c73f3ed6b7e",
    },
    "macho_arm32_string_obfuscation.o": {
        "target_string": b"macho-arm32-string-evidence",
        "architecture": ("arm", 32, "MACH0", "v7"),
        "sha256": "c7241d69d7dae5652031e105ae410976918d1f41ec04be0606b7c292c1bd5485",
    },
}


def _assert_macho_object_string_mutation(tmp_path: Path, fixture_name: str) -> None:
    case = _CASES[fixture_name]
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_before = original[text_start : text_start + text["size"]]
        result = StringObfuscationPass({"probability": 1.0, "encoding": "xor"}).apply(binary)

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    target_offset = original.find(case["target_string"])
    encoded_string = mutated[target_offset : target_offset + len(case["target_string"])]
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    xor_key = case["target_string"][0] ^ encoded_string[0]
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    actual_architecture = (
        architecture["arch"],
        architecture["bits"],
        architecture["format"],
        architecture["machine"],
    )
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == case["sha256"],
        "32-bit Mach-O target": actual_architecture == case["architecture"],
        "one unreferenced string mutated": result["mutations_applied"] == 1
        and case["target_string"] in original
        and case["target_string"] not in mutated,
        "XOR-encoded bytes round-trip to the original string": xor_key != 0
        and bytes(byte ^ xor_key for byte in encoded_string) == case["target_string"],
        "string terminator preserved": mutated[target_offset + len(case["target_string"])] == 0,
        "file size preserved": len(mutated) == len(original),
        "Mach-O header preserved": mutated[:28] == original[:28],
        "code section preserved": text_after == text_before,
        "only selected string bytes changed": target_offset >= 0
        and bool(changed_offsets)
        and changed_offsets <= set(range(target_offset, target_offset + len(case["target_string"]))),
        "object remains parseable": (
            reopened_architecture["arch"],
            reopened_architecture["bits"],
            reopened_architecture["format"],
            reopened_architecture["machine"],
        )
        == case["architecture"],
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_macho_x86_string_obfuscation_mutates_unreferenced_object_data(tmp_path: Path) -> None:
    _assert_macho_object_string_mutation(tmp_path, "macho_x86_string_obfuscation.o")


@pytest.mark.integration
def test_macho_arm32_string_obfuscation_mutates_unreferenced_object_data(tmp_path: Path) -> None:
    _assert_macho_object_string_mutation(tmp_path, "macho_arm32_string_obfuscation.o")


_TRANSACTION_CASES = (
    pytest.param("macho_x86_string_obfuscation.o", id="x86"),
    pytest.param("macho_arm32_string_obfuscation.o", id="arm32"),
)


@pytest.mark.integration
@pytest.mark.parametrize("fixture_name", _TRANSACTION_CASES)
def test_macho_string_obfuscation_probability_zero_is_full_object_noop(tmp_path: Path, fixture_name: str) -> None:
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass({"probability": 0.0, "encoding": "xor", "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero Mach-O string pass retained records")
    expect(target.read_bytes() == original, "probability-zero Mach-O string pass changed the full object")


@pytest.mark.integration
@pytest.mark.parametrize("fixture_name", _TRANSACTION_CASES)
def test_macho_string_obfuscation_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fixture_name: str
) -> None:
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    partial_writes: set[int] = set()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address not in partial_writes and data != current:
                partial_writes.add(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]), "could not inject partial Mach-O write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "the Mach-O fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial Mach-O string write changed the full object")


@pytest.mark.integration
@pytest.mark.parametrize("fixture_name", _TRANSACTION_CASES)
def test_macho_string_obfuscation_validation_rejection_restores_full_object(tmp_path: Path, fixture_name: str) -> None:
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int | None) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
            validations.append(record)
            return ValidationOutcome(validator_type="test-rejection", passed=False, scope="mutation")

    mutation_pass = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "seed": 1337})
    mutation_pass.bind_runtime(validation_manager=RejectValidation())
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the Mach-O string mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the full Mach-O object")


@pytest.mark.integration
@pytest.mark.parametrize("fixture_name", _TRANSACTION_CASES)
def test_macho_string_obfuscation_validation_exception_restores_full_object(tmp_path: Path, fixture_name: str) -> None:
    fixture = _FIXTURES / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(fixture, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def raise_validation(_binary: Binary, record: dict[str, Any]) -> ValidationOutcome:
        validations.append(record)
        raise RuntimeError("injected Mach-O string validation failure")

    mutation_pass = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda _binary, _function_address: {},
            validate_mutation=raise_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator was not called for the Mach-O string mutation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator exception changed the full Mach-O object")
