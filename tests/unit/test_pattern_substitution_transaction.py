"""Failure-injection tests for PatternSubstitution writes."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.pattern_types import Instruction
from tests.utils.assertions import expect

_ADDRESS = 0x1000
_ORIGINAL = b"\x90\x90\x90\x90"
_ASSEMBLED = b"\x31\xc0"
_MUTATED = _ASSEMBLED + b"\x90\x90"


class _MemoryBinary:
    def __init__(self) -> None:
        self.data = bytearray(_ORIGINAL)
        self.write_calls = 0
        self.fail_restore = False
        self.write_mode = "normal"

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS)
        return bytes(self.data[:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _ADDRESS)
        self.write_calls += 1
        if self.write_calls == 1 and self.write_mode == "partial-false":
            self.data[:1] = data[:1]
            return False
        if self.write_calls == 1 and self.write_mode == "partial-true":
            self.data[:1] = data[:1]
            return True
        if self.write_calls > 1 and self.fail_restore:
            self.data[:1] = b"\x00"
            return False
        self.data[: len(data)] = data
        return True

    def reload(self) -> None:
        """Model a reload that does not itself restore a sessionless buffer."""


def _edit(binary: _MemoryBinary, monkeypatch: pytest.MonkeyPatch) -> tuple[PatternSubstitutionPass, bool]:
    mutation_pass = PatternSubstitutionPass({"probability": 1.0})
    monkeypatch.setattr(mutation_pass, "_assemble_replacement", lambda *_args: _ASSEMBLED)
    result = mutation_pass._apply_edit(
        binary,
        _ADDRESS,
        {"addr": _ADDRESS, "size": len(_ORIGINAL), "disasm": "xor eax, eax"},
        {"replacement": [Instruction(opcode="xor eax, eax")], "pool": "test"},
    )
    return mutation_pass, result


def test_partial_write_reporting_failure_is_restored_without_checkpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    binary.write_mode = "partial-false"

    mutation_pass, result = _edit(binary, monkeypatch)

    expect(not result)
    expect(bytes(binary.data) == _ORIGINAL)
    expect(mutation_pass._records == [])


def test_partial_write_reporting_success_is_detected_and_restored(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    binary.write_mode = "partial-true"

    mutation_pass, result = _edit(binary, monkeypatch)

    expect(not result)
    expect(bytes(binary.data) == _ORIGINAL)
    expect(mutation_pass._records == [])


def test_failed_partial_write_with_unverifiable_rollback_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    binary.write_mode = "partial-false"
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        _edit(binary, monkeypatch)


def test_validation_rejection_restores_bytes_without_checkpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    mutation_pass = PatternSubstitutionPass({"probability": 1.0})
    monkeypatch.setattr(mutation_pass, "_assemble_replacement", lambda *_args: _ASSEMBLED)
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False)
    )

    result = mutation_pass._apply_edit(
        binary,
        _ADDRESS,
        {"addr": _ADDRESS, "size": len(_ORIGINAL), "disasm": "xor eax, eax"},
        {"replacement": [Instruction(opcode="xor eax, eax")], "pool": "test"},
    )

    expect(not result)
    expect(bytes(binary.data) == _ORIGINAL)
    expect(mutation_pass._records == [])


def test_validator_exception_restores_bytes_and_removes_record(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    mutation_pass = PatternSubstitutionPass({"probability": 1.0})
    monkeypatch.setattr(mutation_pass, "_assemble_replacement", lambda *_args: _ASSEMBLED)

    def raise_validation_error(_binary: object, _record: object) -> object:
        raise ValueError("validator failed")

    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=raise_validation_error)

    with pytest.raises(ValueError, match="validator failed"):
        mutation_pass._apply_edit(
            binary,
            _ADDRESS,
            {"addr": _ADDRESS, "size": len(_ORIGINAL), "disasm": "xor eax, eax"},
            {"replacement": [Instruction(opcode="xor eax, eax")], "pool": "test"},
        )

    expect(bytes(binary.data) == _ORIGINAL)
    expect(mutation_pass._records == [])
