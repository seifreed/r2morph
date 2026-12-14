"""Failure-injection coverage for atomic DataFlowMutation writes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from tests.utils.assertions import expect

_ADDRESS = 0x1000
_ORIGINAL = b"abc"
_EXPECTED_TRANSACTION_WRITES = 2
_INSTRUCTION = {"addr": _ADDRESS, "size": len(_ORIGINAL), "disasm": "mov rsi, rdi"}
_FUNCTION = {"addr": _ADDRESS, "bits": 64}


class _MemoryBinary:
    def __init__(
        self,
        *,
        write_failure: str | None = None,
        fail_nop_fill: bool = False,
        corrupt_nop_fill: bool = False,
    ) -> None:
        self.memory = bytearray(_ORIGINAL)
        self.write_failure = write_failure
        self.fail_nop_fill = fail_nop_fill
        self.corrupt_nop_fill = corrupt_nop_fill
        self.write_count = 0

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS, f"unexpected read address: {address:#x}")
        return bytes(self.memory[:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _ADDRESS, f"unexpected write address: {address:#x}")
        self.write_count += 1
        if self.write_failure == "first-partial" and self.write_count == 1:
            self.memory[:1] = data[:1]
            return False
        if self.write_failure == "first-partial-success" and self.write_count == 1:
            self.memory[:1] = data[:1]
            return True
        if self.write_failure == "restore-fails" and self.write_count == 1:
            self.memory[:1] = data[:1]
            return False
        if self.write_failure == "restore-fails" and self.write_count > 1:
            return False
        self.memory[: len(data)] = data
        return True

    def assemble(self, _assembly: str, _address: int) -> bytes:
        return b"XY"

    def nop_fill(self, address: int, size: int) -> bool:
        expect(address == _ADDRESS + 2 and size == 1, "unexpected NOP-fill range")
        if self.fail_nop_fill:
            self.memory[2:3] = b"\x90"
            return False
        self.memory[2:3] = b"\xcc" if self.corrupt_nop_fill else b"\x90"
        return True

    def reload(self) -> None:
        return None

    @staticmethod
    def is_analyzed() -> bool:
        return True

    @staticmethod
    def get_arch_info() -> dict[str, Any]:
        return {"arch": "x86", "bits": 64, "format": "ELF64"}

    @staticmethod
    def get_functions() -> list[dict[str, Any]]:
        return [{**_FUNCTION, "size": 10}]


class _RejectingValidator:
    @staticmethod
    def capture_structural_baseline(_binary: Any, _function_address: int) -> dict[str, Any]:
        return {}

    @staticmethod
    def validate_mutation(_binary: Any, _record: dict[str, Any]) -> SimpleNamespace:
        return SimpleNamespace(passed=False)


class _RaisingValidator(_RejectingValidator):
    @staticmethod
    def validate_mutation(_binary: Any, _record: dict[str, Any]) -> SimpleNamespace:
        raise ValueError("injected validator failure")


def _apply(binary: _MemoryBinary, mutation_pass: DataFlowMutationPass | None = None) -> bool:
    selected_pass = mutation_pass or DataFlowMutationPass()
    return selected_pass._apply_substitution(binary, _FUNCTION, _INSTRUCTION, "rsi", "rax")


def test_partial_write_failure_restores_and_verifies_original_bytes() -> None:
    binary = _MemoryBinary(write_failure="first-partial")

    applied = _apply(binary)

    expect(not applied and bytes(binary.memory) == _ORIGINAL)
    expect(
        binary.write_count == _EXPECTED_TRANSACTION_WRITES,
        "partial write should be followed by one restoration write",
    )


def test_partial_write_reported_as_success_is_detected_and_restored() -> None:
    binary = _MemoryBinary(write_failure="first-partial-success")

    applied = _apply(binary)

    expect(not applied and bytes(binary.memory) == _ORIGINAL)
    expect(
        binary.write_count == _EXPECTED_TRANSACTION_WRITES,
        "partial success should be followed by one restoration write",
    )


def test_nop_fill_failure_restores_and_verifies_original_bytes() -> None:
    binary = _MemoryBinary(fail_nop_fill=True)

    applied = _apply(binary)

    expect(not applied and bytes(binary.memory) == _ORIGINAL)


def test_corrupt_successful_nop_fill_restores_and_verifies_original_bytes() -> None:
    binary = _MemoryBinary(corrupt_nop_fill=True)

    applied = _apply(binary)

    expect(not applied and bytes(binary.memory) == _ORIGINAL)


def test_validation_rejection_restores_bytes_without_session_checkpoint() -> None:
    binary = _MemoryBinary()
    mutation_pass = DataFlowMutationPass()
    mutation_pass._validation_manager = _RejectingValidator()

    applied = _apply(binary, mutation_pass)

    expect(not applied and bytes(binary.memory) == _ORIGINAL)
    expect(not mutation_pass._records, "rejected mutation record must be discarded")


def test_validator_exception_restores_bytes_and_discards_record_without_checkpoint() -> None:
    binary = _MemoryBinary()
    mutation_pass = DataFlowMutationPass()
    mutation_pass._validation_manager = _RaisingValidator()

    with pytest.raises(RuntimeError, match="data-flow mutation validation failed") as error:
        _apply(binary, mutation_pass)

    expect(isinstance(error.value.__cause__, ValueError), "validator failure cause was not preserved")
    expect(bytes(binary.memory) == _ORIGINAL, "validator exception left the binary mutated")
    expect(not mutation_pass._records, "validator exception left a mutation record")


def test_failed_restoration_raises_mutation_rollback_error() -> None:
    binary = _MemoryBinary(write_failure="restore-fails")

    with pytest.raises(MutationRollbackError, match="Failed to restore data-flow mutation bytes"):
        _apply(binary)


def test_apply_propagates_mutation_rollback_error() -> None:
    binary = _MemoryBinary(write_failure="restore-fails")
    mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 31})
    mutation_pass._analyze_candidates = lambda *_args: [(_INSTRUCTION, "rsi", "rax")]  # type: ignore[method-assign]

    with pytest.raises(MutationRollbackError, match="Failed to restore data-flow mutation bytes"):
        mutation_pass.apply(binary)
