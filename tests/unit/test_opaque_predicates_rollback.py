"""Failure-injection tests for opaque-predicate cave/trampoline writes."""

from __future__ import annotations

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect

_ENTRY_ADDRESS = 0x1000
_CAVE_ADDRESS = 0x2000
_ORIGINAL_ENTRY = b"\x55" * 5
_REWRITTEN_ENTRY = b"\xe9\x01\x02\x03\x04"
_CAVE_PAYLOAD = b"predicate"
_ORIGINAL_CAVE = b"\xcc" * len(_CAVE_PAYLOAD)
_CAVE_WRITE_ATTEMPT = 1
_ENTRY_WRITE_ATTEMPT = 2
_ENTRY_RESTORE_ATTEMPT = 3


class _FaultInjectingBinary:
    def __init__(self, failure: str) -> None:
        self.failure = failure
        self.entry = bytearray(_ORIGINAL_ENTRY)
        self.cave = bytearray(_ORIGINAL_CAVE)
        self.writes: list[int] = []

    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _ENTRY_ADDRESS:
            return bytes(self.entry[:size])
        if address == _CAVE_ADDRESS:
            return bytes(self.cave[:size])
        raise AssertionError(f"unexpected read address: {address:#x}")

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.writes.append(address)
        attempt = len(self.writes)
        region = self.entry if address == _ENTRY_ADDRESS else self.cave if address == _CAVE_ADDRESS else None
        if region is None:
            raise AssertionError(f"unexpected write address: {address:#x}")

        should_fail = (
            (self.failure == "cave" and attempt == _CAVE_WRITE_ATTEMPT)
            or (self.failure in {"entry", "restore"} and attempt == _ENTRY_WRITE_ATTEMPT)
            or (self.failure == "restore" and attempt == _ENTRY_RESTORE_ATTEMPT)
        )
        if should_fail:
            if self.failure == "restore" and attempt == _ENTRY_RESTORE_ATTEMPT:
                return False
            region[: max(1, len(data) // 2)] = data[: max(1, len(data) // 2)]
            return False

        region[: len(data)] = data
        return True


def _pass_with_relocation_plan() -> OpaquePredicatePass:
    mutation_pass = OpaquePredicatePass()
    mutation_pass._prepare_predicate_relocation = lambda *_args: (  # type: ignore[method-assign]
        _CAVE_ADDRESS,
        len(_CAVE_PAYLOAD),
        _CAVE_PAYLOAD,
        _REWRITTEN_ENTRY,
        _ORIGINAL_ENTRY,
    )
    return mutation_pass


def test_opaque_predicate_restores_partial_cave_write() -> None:
    binary = _FaultInjectingBinary("cave")

    result = _pass_with_relocation_plan()._relocate_predicate(binary, object(), _ENTRY_ADDRESS, 5, [])

    expect(result is None)
    expect(bytes(binary.cave) == _ORIGINAL_CAVE)
    expect(bytes(binary.entry) == _ORIGINAL_ENTRY)
    expect(binary.writes == [_CAVE_ADDRESS, _CAVE_ADDRESS])


def test_opaque_predicate_restores_entry_and_cave_after_partial_trampoline_write() -> None:
    binary = _FaultInjectingBinary("entry")

    result = _pass_with_relocation_plan()._relocate_predicate(binary, object(), _ENTRY_ADDRESS, 5, [])

    expect(result is None)
    expect(bytes(binary.entry) == _ORIGINAL_ENTRY)
    expect(bytes(binary.cave) == _ORIGINAL_CAVE)
    expect(binary.writes == [_CAVE_ADDRESS, _ENTRY_ADDRESS, _ENTRY_ADDRESS, _CAVE_ADDRESS])


def test_opaque_predicate_raises_when_rollback_cannot_verify_entry_bytes() -> None:
    binary = _FaultInjectingBinary("restore")

    with pytest.raises(MutationRollbackError, match="must not be saved"):
        _pass_with_relocation_plan()._relocate_predicate(binary, object(), _ENTRY_ADDRESS, 5, [])

    expect(bytes(binary.entry) != _ORIGINAL_ENTRY)
    expect(bytes(binary.cave) == _ORIGINAL_CAVE)
    expect(binary.writes == [_CAVE_ADDRESS, _ENTRY_ADDRESS, _ENTRY_ADDRESS, _CAVE_ADDRESS])
