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
