"""Failure-injection coverage for generic CodeMobility writes."""

from __future__ import annotations

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests._doubles.in_memory_mobility_binary import InMemoryMobilityBinary
from tests.utils.assertions import expect

_ENTRY = 0x1000
_ENTRY_SIZE = 64
_CAVE = 0x2000
_CAVE_SIZE = 128
_FUNCTIONS = [{"addr": _ENTRY, "size": _ENTRY_SIZE}]
_BLOCKS = [{"addr": _ENTRY, "size": 32, "type": "function", "jump": None, "fail": None}]
_DISASM = [{"disasm": "mov eax, ebx"}]
_SECTIONS = [{"name": ".x", "vaddr": _CAVE, "vsize": _CAVE_SIZE, "perm": "r-x"}]


class _PartialWriteBinary(InMemoryMobilityBinary):
    def __init__(
        self,
        *,
        failed_address: int,
        failure_returns_success: bool = False,
        fail_restore_address: int | None = None,
    ) -> None:
        super().__init__(
            regions={_ENTRY: b"\xcc" * _ENTRY_SIZE, _CAVE: b"\x90" * _CAVE_SIZE},
            functions=_FUNCTIONS,
            blocks=_BLOCKS,
            disasm=_DISASM,
            sections=_SECTIONS,
        )
        self.failed_address = failed_address
        self.failure_returns_success = failure_returns_success
        self.fail_restore_address = fail_restore_address
        self._failure_injected = False
        self._partial_failure_written = False
        self.write_history: list[tuple[int, bytes]] = []

    def write_bytes(self, addr: int, data: bytes) -> bool:
        self.write_history.append((addr, bytes(data)))
        if self._failure_injected and addr == self.fail_restore_address:
            return False
        if addr == self.failed_address and not self._failure_injected:
            self._failure_injected = True
            partial_length = max(1, len(data) // 2)
            super().write_bytes(addr, data[:partial_length])
            self._partial_failure_written = True
            return self.failure_returns_success
        return super().write_bytes(addr, data)


def _apply(binary: InMemoryMobilityBinary) -> tuple[dict[str, int], CodeMobilityPass]:
    mutation_pass = CodeMobilityPass({"probability": 1.0, "preserve_order": True, "seed": 31})
    return mutation_pass.apply(binary), mutation_pass


def _original_bytes(binary: InMemoryMobilityBinary) -> tuple[bytes, bytes]:
    return binary.read_bytes(_ENTRY, _ENTRY_SIZE), binary.read_bytes(_CAVE, _CAVE_SIZE)


def test_partial_cave_write_is_rolled_back_before_skipping_block() -> None:
    binary = _PartialWriteBinary(failed_address=_CAVE)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_partial_entry_write_restores_entry_and_cave() -> None:
    binary = _PartialWriteBinary(failed_address=_ENTRY)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])
    expect(binary.write_history[-2][0] == _ENTRY and binary.write_history[-1][0] == _CAVE)


def test_partial_write_returning_success_is_detected_by_readback() -> None:
    binary = _PartialWriteBinary(failed_address=_CAVE, failure_returns_success=True)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_failed_entry_restoration_raises_mutation_rollback_error() -> None:
    binary = _PartialWriteBinary(failed_address=_ENTRY, fail_restore_address=_ENTRY)

    with pytest.raises(MutationRollbackError, match="Code mobility rollback could not verify"):
        _apply(binary)

    expect(binary._partial_failure_written)
