"""Failure-injection tests for generic function outlining writes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.function_outlining import FunctionOutliningPass, OutlinedChunk
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_ENTRY_ADDRESS = 0x1000
_CAVE_ADDRESS = 0x2000
_CHUNK_SIZE = 5
_CAVE_SIZE = _CHUNK_SIZE + 5
_ENTRY_ORIGINAL = b"\x90" * _CHUNK_SIZE
_CAVE_ORIGINAL = b"\x00" * _CAVE_SIZE


class _PartialWriteBinary:
    def __init__(self, failure: str) -> None:
        self.regions = {
            _ENTRY_ADDRESS: bytearray(_ENTRY_ORIGINAL),
            _CAVE_ADDRESS: bytearray(_CAVE_ORIGINAL),
        }
        self.failure = failure
        self.entry_write_count = 0
        self.cave_write_count = 0
        self.r2 = SimpleNamespace(cmdj=self.cmdj)

    def cmdj(self, _command: str) -> list[dict[str, int]]:
        return []

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.regions[address][:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == _CAVE_ADDRESS:
            self.cave_write_count += 1
            if self.failure == "cave" and self.cave_write_count == 1:
                self.regions[address][0] = data[0]
                return False
        elif address == _ENTRY_ADDRESS:
            self.entry_write_count += 1
            if self.failure in {"entry", "rollback"} and self.entry_write_count == 1:
                self.regions[address][0] = 0xCC
                return False
            if self.failure == "rollback" and data == _ENTRY_ORIGINAL:
                return False

        self.regions[address][: len(data)] = data
        return True


def _pass_and_chunk(monkeypatch: pytest.MonkeyPatch) -> tuple[FunctionOutliningPass, OutlinedChunk]:
    monkeypatch.setattr(
        FunctionOutliningPass,
        "_chunk_bytes",
        staticmethod(lambda binary, chunk: (_ENTRY_ADDRESS, _CHUNK_SIZE, "mov eax, ebx", _ENTRY_ORIGINAL)),
    )
    return (
        FunctionOutliningPass(config={}),
        OutlinedChunk(chunk_id=0x1000, original_address=_ENTRY_ADDRESS, instructions=[{}]),
    )


def _relocate(pass_obj: FunctionOutliningPass, binary: Any, chunk: OutlinedChunk) -> tuple[bool, int]:
    return pass_obj._relocate_chunk(
        binary,
        _ENTRY_ADDRESS,
        chunk,
        [CodeCave(_CAVE_ADDRESS, _CAVE_SIZE, ".text", True)],
        0,
    )


def test_partial_cave_write_is_restored_and_not_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    pass_obj, chunk = _pass_and_chunk(monkeypatch)
    binary = _PartialWriteBinary("cave")

    relocated, _ = _relocate(pass_obj, binary, chunk)

    expect(not relocated)
    expect(binary.read_bytes(_CAVE_ADDRESS, _CAVE_SIZE) == _CAVE_ORIGINAL)
    expect(binary.read_bytes(_ENTRY_ADDRESS, _CHUNK_SIZE) == _ENTRY_ORIGINAL)
    expect(pass_obj.get_records() == [])


def test_partial_entry_write_restores_entry_and_cave(monkeypatch: pytest.MonkeyPatch) -> None:
    pass_obj, chunk = _pass_and_chunk(monkeypatch)
    binary = _PartialWriteBinary("entry")

    relocated, _ = _relocate(pass_obj, binary, chunk)

    expect(not relocated)
    expect(binary.read_bytes(_CAVE_ADDRESS, _CAVE_SIZE) == _CAVE_ORIGINAL)
    expect(binary.read_bytes(_ENTRY_ADDRESS, _CHUNK_SIZE) == _ENTRY_ORIGINAL)
    expect(pass_obj.get_records() == [])


def test_unverifiable_entry_rollback_raises_fatal_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pass_obj, chunk = _pass_and_chunk(monkeypatch)
    binary = _PartialWriteBinary("rollback")

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        _relocate(pass_obj, binary, chunk)

    expect(binary.read_bytes(_CAVE_ADDRESS, _CAVE_SIZE) == _CAVE_ORIGINAL)
    expect(binary.read_bytes(_ENTRY_ADDRESS, _CHUNK_SIZE) != _ENTRY_ORIGINAL)
    expect(pass_obj.get_records() == [])
