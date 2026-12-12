from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.polymorphic_engine import PolymorphicEngine, PolymorphicEnginePass
from r2morph.mutations.polymorphic_engine_models import EngineState
from tests.utils.assertions import expect


class _FileBinary:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.reload_count = 0

    def read_bytes(self, address: int, size: int) -> bytes:
        return self.path.read_bytes()[address : address + size]

    def write_bytes(self, address: int, data: bytes) -> bool:
        with self.path.open("r+b") as stream:
            stream.seek(address)
            stream.write(data)
        return True

    def reload(self) -> None:
        self.reload_count += 1


class _WritePass(MutationPass):
    def __init__(self, *, address: int, data: bytes, fail: bool = False) -> None:
        super().__init__(name=f"Write{address}")
        self.address = address
        self.data = data
        self.fail = fail

    def apply(self, binary: Any) -> dict[str, int]:
        if not binary.write_bytes(self.address, self.data):
            raise RuntimeError("write failed")
        if self.fail:
            raise RuntimeError("forced failure after write")
        return {"mutations_applied": 1}


def _transactional_engine() -> PolymorphicEnginePass:
    mutation_pass = PolymorphicEnginePass(
        {
            "enable_substitution": False,
            "enable_pattern_substitution": False,
            "enable_dead_code": False,
            "enable_reordering": False,
            "enable_flattening": False,
            "enable_string_obfuscation": False,
            "enable_virtualization": False,
            "enable_mobility": False,
            "enable_outlining": False,
        }
    )
    mutation_pass.engine.transitions.clear()
    mutation_pass.engine.mutations.clear()
    mutation_pass.register_mutation("FirstWrite", _WritePass(address=1, data=b"A"))
    mutation_pass.register_mutation("FailingWrite", _WritePass(address=4, data=b"B", fail=True))
    mutation_pass.engine.add_transition(EngineState.INIT, EngineState.SUBSTITUTED, "FirstWrite")
    mutation_pass.engine.add_transition(EngineState.SUBSTITUTED, EngineState.PATTERN_SUBSTITUTED, "FailingWrite")
    return mutation_pass


def test_direct_apply_restores_the_whole_file_after_a_later_stage_fails(tmp_path: Path) -> None:
    image = tmp_path / "sample.bin"
    original = b"0123456789"
    image.write_bytes(original)
    binary = _FileBinary(image)

    with pytest.raises(RuntimeError, match="Polymorphic transition 'FailingWrite' failed"):
        _transactional_engine().apply(binary)

    expect(image.read_bytes() == original)
    expect(binary.reload_count == 1)


def test_unregistered_transition_is_a_failure_and_rolls_back_prior_stages(tmp_path: Path) -> None:
    image = tmp_path / "sample.bin"
    original = b"0123456789"
    image.write_bytes(original)
    binary = _FileBinary(image)
    mutation_pass = _transactional_engine()
    del mutation_pass.engine.mutations["FailingWrite"]

    with pytest.raises(RuntimeError, match="Polymorphic transition 'FailingWrite' failed"):
        mutation_pass.apply(binary)

    expect(image.read_bytes() == original)
    expect(binary.reload_count == 1)


def test_direct_apply_raises_rollback_error_when_file_restore_cannot_be_verified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image = tmp_path / "sample.bin"
    original = b"0123456789"
    image.write_bytes(original)
    binary = _FileBinary(image)

    def _pretend_file_was_restored(_path: Path, data: bytes) -> int:
        return len(data)

    monkeypatch.setattr(Path, "write_bytes", _pretend_file_was_restored)
    with pytest.raises(MutationRollbackError, match="could not verify the restored file"):
        _transactional_engine().apply(binary)

    expect(image.read_bytes() != original, "fault injection should leave bytes unrestored")


class _FixedRandom:
    def __init__(self, value: float) -> None:
        self.value = value

    @staticmethod
    def shuffle(items: list[Any]) -> None:
        return None

    def random(self) -> float:
        return self.value


def test_transition_probability_can_skip_a_stage() -> None:
    engine = PolymorphicEngine()
    engine.rng = _FixedRandom(0.5)  # type: ignore[assignment]
    engine.add_transition(EngineState.INIT, EngineState.SUBSTITUTED, "Never", probability=0.0)

    expect(engine.select_transition(EngineState.INIT, {}) is None)


def test_transition_probability_selects_a_stage_at_the_one_boundary() -> None:
    engine = PolymorphicEngine()
    engine.rng = _FixedRandom(0.999)  # type: ignore[assignment]
    engine.add_transition(EngineState.INIT, EngineState.SUBSTITUTED, "Always", probability=1.0)

    selected = engine.select_transition(EngineState.INIT, {})
    expect(selected is not None and selected.mutation_name == "Always")
