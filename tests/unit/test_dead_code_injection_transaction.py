"""Failure-injection coverage for atomic DeadCodeInjection writes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from tests.utils.assertions import expect

_ADDRESS = 0x1000
_ORIGINAL = b"\x90\x90\x90\x90"
_REPLACEMENT = b"\x89\xdb\x90\x90"
_FUNCTION = {"addr": _ADDRESS, "offset": _ADDRESS, "size": len(_ORIGINAL)}
_INSTRUCTIONS = [
    {"addr": _ADDRESS, "offset": _ADDRESS, "size": len(_ORIGINAL), "opcode": "nop", "bytes": _ORIGINAL.hex()}
]
_WRITE_COUNT_WITH_RESTORATION = 2


class _MemoryBinary:
    def __init__(self, *, write_mode: str | None = None) -> None:
        self.memory = bytearray(_ORIGINAL)
        self.write_mode = write_mode
        self.write_count = 0
        self.xrefs: dict[int, list[dict[str, int]]] = {}
        self.r2 = SimpleNamespace(cmdj=self._cmdj)

    def _cmdj(self, command: str) -> list[dict[str, int]]:
        target = int(command.rsplit("0x", 1)[1], 16)
        return self.xrefs.get(target, [])

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS, f"unexpected read address: {address:#x}")
        return bytes(self.memory[:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _ADDRESS, f"unexpected write address: {address:#x}")
        self.write_count += 1
        if self.write_count == 1 and self.write_mode in {"partial-false", "partial-true", "rollback-fails"}:
            self.memory[:1] = data[:1]
            return self.write_mode == "partial-true"
        if self.write_count > 1 and self.write_mode in {"rollback-fails", "validation-rollback-fails"}:
            return False
        self.memory[: len(data)] = data
        return True

    def get_function_disasm(self, address: int) -> list[dict[str, Any]]:
        expect(address == _ADDRESS, f"unexpected function address: {address:#x}")
        return list(_INSTRUCTIONS)

    @staticmethod
    def get_arch_family() -> tuple[str, int]:
        return "arm", 32

    def reload(self) -> None:
        return None


class _RejectingValidator:
    @staticmethod
    def capture_structural_baseline(_binary: Any, _function_address: int) -> dict[str, Any]:
        return {}

    @staticmethod
    def validate_mutation(_binary: Any, _record: dict[str, Any]) -> SimpleNamespace:
        return SimpleNamespace(passed=False)


class _RaisingValidator:
    @staticmethod
    def capture_structural_baseline(_binary: Any, _function_address: int) -> dict[str, Any]:
        return {}

    @staticmethod
    def validate_mutation(_binary: Any, _record: dict[str, Any]) -> None:
        raise ValueError("validator failed")


def _pass() -> DeadCodeInjectionPass:
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "min_padding_size": 1,
            "probability": 1.0,
            "seed": 1337,
        }
    )
    mutation_pass._generate_dead_code_for_size = lambda _binary, _size, _address: _REPLACEMENT
    return mutation_pass


def _apply(
    binary: _MemoryBinary,
    mutation_pass: DeadCodeInjectionPass | None = None,
) -> tuple[int, int, DeadCodeInjectionPass]:
    selected_pass = mutation_pass or _pass()
    result = selected_pass._inject_dead_code(binary, _FUNCTION)
    return result[0], result[1], selected_pass


@pytest.mark.parametrize("write_mode", ["partial-false", "partial-true"])
def test_partial_write_is_detected_and_original_bytes_are_restored(write_mode: str) -> None:
    binary = _MemoryBinary(write_mode=write_mode)

    mutations, _points, mutation_pass = _apply(binary)

    expect(mutations == 0 and bytes(binary.memory) == _ORIGINAL)
    expect(
        binary.write_count == _WRITE_COUNT_WITH_RESTORATION,
        "failed write should be followed by one verified restoration",
    )
    expect(not mutation_pass.get_records(), "failed write must not create a mutation record")


def test_failed_restoration_raises_mutation_rollback_error() -> None:
    binary = _MemoryBinary(write_mode="rollback-fails")

    with pytest.raises(MutationRollbackError, match="Failed to restore dead-code mutation bytes"):
        _apply(binary)


def test_validation_rejection_restores_bytes_without_a_session_checkpoint() -> None:
    binary = _MemoryBinary()
    mutation_pass = _pass()
    mutation_pass.bind_runtime(validation_manager=_RejectingValidator())

    mutations, _points, selected_pass = _apply(binary, mutation_pass)

    expect(mutations == 0 and bytes(binary.memory) == _ORIGINAL)
    expect(
        binary.write_count == _WRITE_COUNT_WITH_RESTORATION,
        "rejected mutation should be restored without a session",
    )
    expect(not selected_pass.get_records(), "rejected mutation record should be discarded")


def test_failed_validation_rollback_raises_and_discards_record() -> None:
    binary = _MemoryBinary(write_mode="validation-rollback-fails")
    mutation_pass = _pass()
    mutation_pass.bind_runtime(validation_manager=_RejectingValidator())

    with pytest.raises(MutationRollbackError, match="Failed to restore dead-code mutation bytes"):
        _apply(binary, mutation_pass)

    expect(not mutation_pass.get_records(), "unrestored rejected mutation must not keep an accepted record")


def test_validation_exception_restores_bytes_and_discards_record() -> None:
    binary = _MemoryBinary()
    mutation_pass = _pass()
    mutation_pass.bind_runtime(validation_manager=_RaisingValidator())

    with pytest.raises(ValueError, match="validator failed"):
        _apply(binary, mutation_pass)

    expect(bytes(binary.memory) == _ORIGINAL)
    expect(not mutation_pass.get_records(), "validator exception must not leave a successful record")


def test_successful_write_is_verified_and_records_exact_original_bytes() -> None:
    binary = _MemoryBinary()

    mutations, points, mutation_pass = _apply(binary)

    expect(mutations == 1 and points == 1 and bytes(binary.memory) == _REPLACEMENT)
    records = mutation_pass.get_records()
    expect(len(records) == 1)
    expect(records[0].original_bytes == _ORIGINAL.hex())
    expect(records[0].mutated_bytes == _REPLACEMENT.hex())


def test_padding_with_interior_branch_target_fails_closed_before_writes() -> None:
    binary = _MemoryBinary()
    binary.xrefs[_ADDRESS + 2] = [{"from": 0x2000}]

    mutations, points, mutation_pass = _apply(binary)

    expect(mutations == 0 and points == 1)
    expect(bytes(binary.memory) == _ORIGINAL and binary.write_count == 0)
    expect(not mutation_pass.get_records())


def test_bytes_that_changed_after_disassembly_fail_closed_before_writes() -> None:
    binary = _MemoryBinary()
    binary.memory[0] = 0xCC

    mutations, points, mutation_pass = _apply(binary)

    expect(mutations == 0 and points == 1)
    expect(bytes(binary.memory) == b"\xcc" + _ORIGINAL[1:] and binary.write_count == 0)
    expect(not mutation_pass.get_records())


def test_padding_without_decoded_bytes_fails_closed_before_writes() -> None:
    binary = _MemoryBinary()
    binary.get_function_disasm = lambda _address: [
        {"addr": _ADDRESS, "offset": _ADDRESS, "size": len(_ORIGINAL), "opcode": "nop"}
    ]

    mutations, points, mutation_pass = _apply(binary)

    expect(mutations == 0 and points == 1)
    expect(bytes(binary.memory) == _ORIGINAL and binary.write_count == 0)
    expect(not mutation_pass.get_records())


def test_unavailable_xref_metadata_fails_closed_before_writes() -> None:
    binary = _MemoryBinary()
    binary.r2.cmdj = lambda _command: None

    mutations, points, mutation_pass = _apply(binary)

    expect(mutations == 0 and points == 1)
    expect(bytes(binary.memory) == _ORIGINAL and binary.write_count == 0)
    expect(not mutation_pass.get_records())


def test_zero_probability_never_mutates_even_when_random_draw_is_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    mutation_pass = _pass()
    mutation_pass.probability = 0.0
    monkeypatch.setattr("r2morph.mutations.dead_code_injection.random.random", lambda: 0.0)

    result = mutation_pass._inject_at_point(
        binary,
        _ADDRESS,
        _INSTRUCTIONS,
        "arm",
        {"addr": _ADDRESS, "size": len(_ORIGINAL), "type": "padding"},
    )

    expect(result == 0 and binary.write_count == 0)
    expect(bytes(binary.memory) == _ORIGINAL)
