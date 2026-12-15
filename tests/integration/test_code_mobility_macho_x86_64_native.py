"""Native x86-64 Mach-O CodeMobility evidence for a pinned code-cave fixture."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.platform.codesign import CodeSigner
from tests.integration.test_macho_x86_64_native import (
    _build_x86_64_macho_with_opaque_predicate_cave,
    _execute_x86_64_macho,
    _require_x86_64_macho_native,
)
from tests.utils.assertions import expect


def _candidate_block_addresses(binary: Binary) -> set[int]:
    probe = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 20261204})
    plan = probe._safe_mobility_plan(binary, binary.get_functions())
    expect(plan.blocks, "native fixture has no movable code-mobility block")
    return {int(block.original_address) for block in plan.blocks}


class _PartialWrite:
    def __init__(self, binary: Binary, write_site: str, entry_addresses: set[int]) -> None:
        self._binary = binary
        self._write_bytes = binary.write_bytes
        self._write_site = write_site
        self._entry_addresses = entry_addresses
        self.triggered = False
        self.calls: list[int] = []
        self._originals: dict[int, bytes] = {}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.calls.append(address)
        should_fail = (
            address in self._entry_addresses if self._write_site == "entry" else address not in self._entry_addresses
        )
        original = self._originals.get(address)
        if original is None:
            original = self._binary.read_bytes(address, len(data))
            self._originals[address] = original
        if should_fail and data != original:
            self.triggered = True
            expect(len(data) > 1, "code-mobility write was too small for partial-write injection")
            expect(self._write_bytes(address, data[: len(data) // 2]), "could not inject partial write")
            return False
        return self._write_bytes(address, data)


def _copy_native_fixture(tmp_path: Path) -> tuple[Path, Path, bytes, tuple[int, str, str]]:
    _require_x86_64_macho_native()
    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    target = tmp_path / "macho_x86_64_code_mobility_native"
    shutil.copy2(original, target)
    original_bytes = target.read_bytes()
    original_result = _execute_x86_64_macho(original)
    return original, target, original_bytes, original_result


@pytest.mark.integration
def test_macho_x86_64_code_mobility_preserves_native_observables_and_signs(tmp_path: Path) -> None:
    original, target, _, original_result = _copy_native_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    signer = CodeSigner()
    signed = signer.sign(target, adhoc=True)
    expect(
        signed
        and signer.verify(target)
        and result["blocks_moved"] > 0
        and _execute_x86_64_macho(original) == original_result
        and _execute_x86_64_macho(target) == original_result,
        f"Mach-O CodeMobility changed native observables or invalidated signing: {result!r}",
    )


@pytest.mark.integration
def test_macho_x86_64_code_mobility_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _, target, original_bytes, original_result = _copy_native_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass({"probability": 0.0, "max_blocks": 50, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_bytes, "probability-zero changed the full Mach-O image")
    expect(_execute_x86_64_macho(target) == original_result, "probability-zero changed native execution")


@pytest.mark.integration
@pytest.mark.parametrize("validation_mode", ("reject", "raise"), ids=("reject", "raise"))
def test_macho_x86_64_code_mobility_validation_failure_restores_native_image(
    tmp_path: Path, validation_mode: str
) -> None:
    original, target, original_bytes, original_result = _copy_native_fixture(tmp_path)
    validation_calls: list[dict[str, Any]] = []

    def validate(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        validation_calls.append(record)
        if validation_mode == "raise":
            raise RuntimeError("injected native CodeMobility validation failure")
        return SimpleNamespace(passed=False)

    mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 20261204})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {"captured": True},
            validate_mutation=validate,
        ),
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        if validation_mode == "raise":
            with pytest.raises(RuntimeError, match="injected native CodeMobility validation failure"):
                mutation_pass.apply(binary)
        else:
            result = mutation_pass.apply(binary)
            expect(result["blocks_moved"] == 0, result)
        binary.save()

    expect(validation_calls, "native CodeMobility did not reach validation")
    expect(not mutation_pass.get_records(), "failed native CodeMobility retained mutation records")
    expect(target.read_bytes() == original_bytes, "validation failure did not restore the full Mach-O image")
    expect(_execute_x86_64_macho(original) == original_result)
    expect(_execute_x86_64_macho(target) == original_result)


@pytest.mark.integration
@pytest.mark.parametrize("write_site", ("cave", "entry"), ids=("cave", "entry"))
def test_macho_x86_64_code_mobility_partial_write_restores_native_image(
    tmp_path: Path, write_site: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    original, target, original_bytes, original_result = _copy_native_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        entry_addresses = _candidate_block_addresses(binary)
        proxy = _PartialWrite(binary, write_site, entry_addresses)
        monkeypatch.setattr(binary, "write_bytes", proxy.write_bytes)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(proxy.triggered, f"native CodeMobility did not reach {write_site} write: {proxy.calls!r}, {result!r}")
    expect(result["blocks_moved"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_bytes, f"partial {write_site} write changed the full Mach-O image")
    expect(_execute_x86_64_macho(original) == original_result)
    expect(_execute_x86_64_macho(target) == original_result)
