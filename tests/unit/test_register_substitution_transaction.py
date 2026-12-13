"""Transactional restoration tests for register substitutions."""

from __future__ import annotations

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from tests.utils.assertions import expect


class _MemoryBinary:
    def __init__(self, *, corrupt_restore_address: int | None = None) -> None:
        self.memory = {0x1000: b"\xcc", 0x2000: b"\xcd"}
        self.corrupt_restore_address = corrupt_restore_address

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == self.corrupt_restore_address:
            self.memory[address] = bytes([data[0] ^ 0xFF])
            return True
        self.memory[address] = data
        return True

    def read_bytes(self, address: int, size: int) -> bytes:
        return self.memory[address][:size]


def test_restore_substitution_reads_back_each_original_range() -> None:
    binary = _MemoryBinary(corrupt_restore_address=0x1000)
    mutation_pass = RegisterSubstitutionPass()

    try:
        mutation_pass._restore_substitution(binary, [(0x1000, b"\x90"), (0x2000, b"\x91")], 0)
    except MutationRollbackError as error:
        expect("0x1000" in str(error))
    else:
        raise AssertionError("register-substitution rollback accepted mismatched readback bytes")

    expect(binary.memory[0x2000] == b"\x91", "rollback stopped before restoring every range")


def test_restore_substitution_accepts_exact_readback() -> None:
    binary = _MemoryBinary()
    mutation_pass = RegisterSubstitutionPass()

    mutation_pass._restore_substitution(binary, [(0x1000, b"\x90"), (0x2000, b"\x91")], 0)

    expect(binary.memory == {0x1000: b"\x90", 0x2000: b"\x91"})
