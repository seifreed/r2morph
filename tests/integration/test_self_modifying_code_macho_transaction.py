"""Transaction and validator-failure guarantees for Mach-O self-modifying code."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_MACHO_FIXTURES = (
    "self_modifying_code_macho_x86_64",
    "self_modifying_code_macho_i386",
    "self_modifying_code_macho_arm64",
    "self_modifying_code_macho_arm32",
)
_PARTIAL_WRITE_OUTCOMES = ("partial-false", "partial-true", "partial-raises")


@pytest.mark.parametrize("fixture_name", _MACHO_FIXTURES)
def test_macho_probability_zero_is_a_full_file_noop(tmp_path: Path, fixture_name: str) -> None:
    source = _FIXTURE_DIR / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(source, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 0.0, "seed": 1337})
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0)
        expect(not mutation.get_records())

    expect(target.read_bytes() == before)


@pytest.mark.parametrize("fixture_name", _MACHO_FIXTURES)
def test_macho_validation_rejection_restores_full_file_and_discards_record(tmp_path: Path, fixture_name: str) -> None:
    source = _FIXTURE_DIR / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(source, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        mutation._validation_manager = SimpleNamespace(
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False)
        )
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0)
        expect(len(validations) == 1)
        expect(not mutation.get_records())

    expect(target.read_bytes() == before)


@pytest.mark.parametrize("fixture_name", _MACHO_FIXTURES)
def test_macho_validation_exception_restores_full_file_and_propagates(tmp_path: Path, fixture_name: str) -> None:
    source = _FIXTURE_DIR / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(source, target)
    before = target.read_bytes()

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise RuntimeError("injected validation failure")

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        mutation._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
        with pytest.raises(RuntimeError, match="injected validation failure"):
            mutation.apply(binary)
        expect(not mutation.get_records())

    expect(target.read_bytes() == before)


@pytest.mark.parametrize("fixture_name", _MACHO_FIXTURES)
@pytest.mark.parametrize("failing_write", (1, 2, 3))
@pytest.mark.parametrize("outcome", _PARTIAL_WRITE_OUTCOMES)
def test_macho_partial_write_restores_full_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fixture_name: str,
    failing_write: int,
    outcome: str,
) -> None:
    source = _FIXTURE_DIR / fixture_name
    target = tmp_path / fixture_name
    shutil.copyfile(source, target)
    before = target.read_bytes()
    write_count = 0

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal write_count
            write_count += 1
            if write_count != failing_write:
                return original_write(address, data)

            expect(len(data) > 1, "fault injection requires a multi-byte write")
            expect(original_write(address, data[:1]), "failed to inject the partial write")
            if outcome == "partial-raises":
                raise OSError("injected partial Mach-O write")
            return outcome == "partial-true"

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        if outcome == "partial-raises":
            with pytest.raises(OSError, match="injected partial Mach-O write"):
                mutation.apply(binary)
        else:
            result = mutation.apply(binary)
            expect(result["functions_encrypted"] == 0)
        expect(not mutation.get_records())
        binary.save()

    expect(write_count >= failing_write)
    expect(target.read_bytes() == before, f"{fixture_name} retained bytes after {outcome} at write {failing_write}")
