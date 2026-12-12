from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRecord, MutationRollbackError
from r2morph.mutations.cff_jump_obfuscator import write_bytes_transactionally
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.control_flow_flattening_strategies import add_opaque_predicate
from tests.utils.assertions import expect

_ADDRESS = 0x1000
_ORIGINAL = b"\x90\x90\x90\x90"
_REPLACEMENT = b"\x91\x91\x91\x91"


def _record() -> MutationRecord:
    return MutationRecord(
        "ControlFlowFlattening",
        _ADDRESS,
        _ADDRESS,
        _ADDRESS + len(_ORIGINAL) - 1,
        _ORIGINAL.hex(),
        _REPLACEMENT.hex(),
        "before",
        "after",
        "control_flow_flattening",
    )


class _MemoryBinary:
    def __init__(self) -> None:
        self.data = bytearray(_ORIGINAL)
        self.write_calls = 0
        self.partial_write_calls: set[int] = set()
        self.fail_restore = False

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS)
        return bytes(self.data[:size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _ADDRESS)
        self.write_calls += 1
        if self.fail_restore and self.write_calls > 1:
            self.data[0] = 0
            return False
        if self.write_calls in self.partial_write_calls:
            self.data[:1] = data[:1]
            return False
        self.data[: len(data)] = data
        return True


def test_transactional_write_verifies_successful_bytes() -> None:
    binary = _MemoryBinary()

    expect(write_bytes_transactionally(binary, _ADDRESS, _REPLACEMENT))
    expect(binary.read_bytes(_ADDRESS, len(_REPLACEMENT)) == _REPLACEMENT)


def test_partial_write_is_rolled_back_even_when_writer_reports_failure() -> None:
    binary = _MemoryBinary()
    binary.partial_write_calls.add(1)

    expect(not write_bytes_transactionally(binary, _ADDRESS, _REPLACEMENT))
    expect(binary.read_bytes(_ADDRESS, len(_ORIGINAL)) == _ORIGINAL)


def test_unverifiable_partial_write_rollback_raises() -> None:
    binary = _MemoryBinary()
    binary.partial_write_calls.add(1)
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError):
        write_bytes_transactionally(binary, _ADDRESS, _REPLACEMENT)


def test_unproven_opaque_predicate_fails_closed_without_writing() -> None:
    binary = _MemoryBinary()

    expect(not add_opaque_predicate(binary, _ADDRESS, len(_ORIGINAL), "x86", 64))
    expect(binary.write_calls == 0)
    expect(binary.read_bytes(_ADDRESS, len(_ORIGINAL)) == _ORIGINAL)


def test_validation_rejection_rolls_back_without_session_checkpoint() -> None:
    binary = _MemoryBinary()
    binary.data[:] = _REPLACEMENT
    mutation_pass = ControlFlowFlatteningPass()
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False)
    )
    mutation_pass._records.append(_record())

    expect(not mutation_pass._mutation_is_valid(binary, "fixture", None, _ADDRESS, _ORIGINAL))
    expect(binary.read_bytes(_ADDRESS, len(_ORIGINAL)) == _ORIGINAL)
    expect(mutation_pass._records == [])
    expect(mutation_pass._validation_status == "rejected")


def test_absent_validator_is_explicitly_unverified() -> None:
    binary = _MemoryBinary()
    mutation_pass = ControlFlowFlatteningPass()
    mutation_pass._records.append(_record())

    expect(mutation_pass._mutation_is_valid(binary, "fixture", None, _ADDRESS, _ORIGINAL))
    expect(len(mutation_pass._records) == 1)
    expect(mutation_pass._validation_status == "not_run")
