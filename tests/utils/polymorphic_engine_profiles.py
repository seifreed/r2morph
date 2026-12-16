"""Shared file-transaction checks for bounded PolymorphicEngine profiles."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from tests.utils.assertions import expect

_DISABLED_STAGES = {
    "enable_substitution": False,
    "enable_pattern_substitution": False,
    "enable_dead_code": False,
    "enable_reordering": False,
    "enable_flattening": False,
    "enable_virtualization": False,
    "enable_string_obfuscation": False,
    "enable_mobility": False,
    "enable_outlining": False,
}
_MIN_ROLLBACK_WRITE_ATTEMPTS = 2


def assert_disabled_profile_is_full_file_noop(fixture: Path, tmp_path: Path, analysis: str = "aaa") -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / fixture.name
    shutil.copyfile(fixture, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze(analysis)
        mutation_pass = PolymorphicEnginePass(_DISABLED_STAGES)
        result = mutation_pass.apply(binary)

    expect(target.read_bytes() == original_image, "disabled PolymorphicEngine stages changed the file")
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


def assert_partial_write_restores_full_file(  # noqa: PLR0913, PLR0917
    fixture: Path,
    tmp_path: Path,
    config: dict[str, Any],
    stage_name: str | None,
    analysis: str = "aaa",
    prepare: Callable[[Binary], None] | None = None,
) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / fixture.name
    shutil.copyfile(fixture, target)
    original_image = target.read_bytes()
    write_attempts = 0
    partial_write_observed = False
    restore_pending: tuple[int, bytes] | None = None

    with Binary(target, writable=True) as binary:
        binary.analyze(analysis)
        if prepare is not None:
            prepare(binary)
        mutation_pass = PolymorphicEnginePass(config)
        child_passes = (
            [mutation_pass.engine.mutations[stage_name]]
            if stage_name is not None
            else list(mutation_pass.engine.mutations.values())
        )
        for child_pass in child_passes:
            if hasattr(child_pass, "probability"):
                child_pass.probability = 1.0
        original_write_bytes = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal write_attempts, partial_write_observed, restore_pending
            write_attempts += 1
            if restore_pending is not None and address == restore_pending[0] and data.startswith(restore_pending[1]):
                restore_pending = None
                return original_write_bytes(address, data)

            original = binary.read_bytes(address, len(data))
            restore_pending = (address, original)
            if not partial_write_observed:
                changed_index = next(
                    (index for index, (old, new) in enumerate(zip(original, data, strict=True)) if old != new), None
                )
                if changed_index is None:
                    return False
                partial_write_observed = original_write_bytes(
                    address + changed_index, data[changed_index : changed_index + 1]
                )
            return False

        binary.write_bytes = partial_write_once  # type: ignore[method-assign]
        result = mutation_pass.apply(binary)

    expect(partial_write_observed, "fault injection did not create a short write")
    expect(write_attempts >= _MIN_ROLLBACK_WRITE_ATTEMPTS, write_attempts)
    expect(target.read_bytes() == original_image, "partial child-stage write changed the full file")
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


def assert_validation_rejection_restores_full_file(  # noqa: PLR0913, PLR0917
    fixture: Path,
    tmp_path: Path,
    config: dict[str, Any],
    stage_name: str,
    analysis: str = "aaa",
    prepare: Callable[[Binary], None] | None = None,
) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / fixture.name
    shutil.copyfile(fixture, target)
    original_image = target.read_bytes()
    validated_records: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze(analysis)
        if prepare is not None:
            prepare(binary)
        mutation_pass = PolymorphicEnginePass(config)
        child_pass = mutation_pass.engine.mutations[stage_name]
        child_pass.probability = 1.0
        child_passes = [child_pass] if child_pass is not None else list(mutation_pass.engine.mutations.values())
        for child_pass in child_passes:
            child_pass._validation_manager = SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: (
                    validated_records.append(record) or SimpleNamespace(passed=False)
                ),
            )
        result = mutation_pass.apply(binary)

    expect(len(validated_records) == 1, validated_records)
    expect(target.read_bytes() == original_image, "validator rejection changed the full file")
    expect(result["mutations_applied"] == 0, result)
    expect(mutation_pass.get_records() == [])


def assert_validator_exception_restores_full_file(  # noqa: PLR0913, PLR0917
    fixture: Path,
    tmp_path: Path,
    config: dict[str, Any],
    stage_name: str | None,
    analysis: str = "aaa",
    prepare: Callable[[Binary], None] | None = None,
) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / fixture.name
    shutil.copyfile(fixture, target)
    original_image = target.read_bytes()
    validated_records: list[dict[str, Any]] = []

    def fail_validation(_binary: Binary, record: dict[str, Any]) -> Any:
        validated_records.append(record)
        raise RuntimeError("synthetic validator failure")

    with Binary(target, writable=True) as binary:
        binary.analyze(analysis)
        if prepare is not None:
            prepare(binary)
        mutation_pass = PolymorphicEnginePass(config)
        child_passes = (
            [mutation_pass.engine.mutations[stage_name]]
            if stage_name is not None
            else list(mutation_pass.engine.mutations.values())
        )
        for child_pass in child_passes:
            if hasattr(child_pass, "probability"):
                child_pass.probability = 1.0
            child_pass._validation_manager = SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        try:
            mutation_pass.apply(binary)
        except RuntimeError as error:
            expect("synthetic validator failure" in str(error), str(error))

    expect(len(validated_records) == 1, validated_records)
    expect(target.read_bytes() == original_image, "validator exception changed the full file")
    expect(mutation_pass.get_records() == [])
