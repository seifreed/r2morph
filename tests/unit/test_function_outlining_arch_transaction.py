"""Failure-injection coverage for bounded cross-architecture outlining writes."""

from __future__ import annotations

from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect

_CAVE = 0x2000
_ENTRY = 0x1000
_ORIGINAL_CAVE = b"\x00" * 8
_ORIGINAL_ENTRY = b"\x01" * 4
_MUTATED_CAVE = b"\x02" * 8
_MUTATED_ENTRY = b"\x03" * 4


class _MemoryBinary:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.regions = {
            _CAVE: bytearray(_ORIGINAL_CAVE),
            _ENTRY: bytearray(_ORIGINAL_ENTRY),
        }
        self.write_counts: dict[int, int] = {}

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.regions[address][:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        count = self.write_counts.get(address, 0) + 1
        self.write_counts[address] = count
        if self.mode == "cave-partial" and address == _CAVE and count == 1:
            self.regions[address][0] = data[0]
            return False
        if self.mode in {"entry-partial", "rollback-failure"} and address == _ENTRY and count == 1:
            self.regions[address][0] = data[0]
            return False
        if self.mode == "entry-exception" and address == _ENTRY and count == 1:
            self.regions[address][:2] = data[:2]
            raise OSError("injected write failure")
        if self.mode == "entry-mismatch" and address == _ENTRY and count == 1:
            self.regions[address][0] = 0xFE
            return True
        if self.mode == "rollback-failure" and address == _ENTRY and data == _ORIGINAL_ENTRY:
            return False
        self.regions[address][: len(data)] = data
        return True


def _apply(binary: Any) -> bool:
    return FunctionOutliningPass._write_architecture_transaction(
        binary,
        [
            (_CAVE, _MUTATED_CAVE, _ORIGINAL_CAVE, "test cave"),
            (_ENTRY, _MUTATED_ENTRY, _ORIGINAL_ENTRY, "test entry"),
        ],
    )


@pytest.mark.parametrize("mode", ["cave-partial", "entry-partial"])
def test_arch_transaction_restores_all_regions_without_checkpoint(mode: str) -> None:
    binary = _MemoryBinary(mode)

    expect(not _apply(binary))

    expect(binary.read_bytes(_CAVE, len(_ORIGINAL_CAVE)) == _ORIGINAL_CAVE)
    expect(binary.read_bytes(_ENTRY, len(_ORIGINAL_ENTRY)) == _ORIGINAL_ENTRY)


def test_arch_transaction_restores_after_write_exception_without_checkpoint() -> None:
    binary = _MemoryBinary("entry-exception")

    with pytest.raises(OSError, match="injected write failure"):
        _apply(binary)

    expect(binary.read_bytes(_CAVE, len(_ORIGINAL_CAVE)) == _ORIGINAL_CAVE)
    expect(binary.read_bytes(_ENTRY, len(_ORIGINAL_ENTRY)) == _ORIGINAL_ENTRY)


def test_arch_transaction_restores_readback_mismatch_without_checkpoint() -> None:
    binary = _MemoryBinary("entry-mismatch")

    expect(not _apply(binary))

    expect(binary.read_bytes(_CAVE, len(_ORIGINAL_CAVE)) == _ORIGINAL_CAVE)
    expect(binary.read_bytes(_ENTRY, len(_ORIGINAL_ENTRY)) == _ORIGINAL_ENTRY)


def test_arch_transaction_fails_closed_when_rollback_cannot_be_verified() -> None:
    binary = _MemoryBinary("rollback-failure")

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        _apply(binary)

    expect(binary.read_bytes(_CAVE, len(_ORIGINAL_CAVE)) == _ORIGINAL_CAVE)
    expect(binary.read_bytes(_ENTRY, len(_ORIGINAL_ENTRY)) != _ORIGINAL_ENTRY)
