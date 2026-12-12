from __future__ import annotations

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.stack_strings import StackStringsPass
from tests.utils.assertions import expect


class _MemoryBinary:
    def __init__(self) -> None:
        self.memory = bytearray(b"\x00" * 0x80)
        self.write_count = 0
        self.fail_write_number: int | None = None
        self.fail_restore_address: int | None = None

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.memory[address : address + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.write_count += 1
        original = _original_bytes().get(address)
        if address == self.fail_restore_address and original == data and self.read_bytes(address, len(data)) != data:
            self.memory[address + len(data) - 1] = ord("X")
            return False
        if self.write_count == self.fail_write_number:
            partial_size = max(1, len(data) // 2)
            self.memory[address : address + partial_size] = data[:partial_size]
            return False
        self.memory[address : address + len(data)] = data
        return True


def _original_bytes() -> dict[int, bytes]:
    return {0x10: b"cave", 0x30: b"text", 0x50: b"site"}


def _transaction_writes() -> tuple[tuple[int, bytes, bytes], ...]:
    originals = _original_bytes()
    return (
        (0x10, b"CAVE", originals[0x10]),
        (0x30, b"TEXT", originals[0x30]),
        (0x50, b"SITE", originals[0x50]),
    )


def _binary() -> _MemoryBinary:
    binary = _MemoryBinary()
    for address, data in _original_bytes().items():
        binary.memory[address : address + len(data)] = data
    return binary


@pytest.mark.parametrize("failed_write", (1, 2, 3))
def test_stack_string_transaction_restores_partial_write_at_each_site(failed_write: int) -> None:
    binary = _binary()
    binary.fail_write_number = failed_write

    result = StackStringsPass._write_transactionally(binary, _transaction_writes())

    expect(result is False)
    expect(all(binary.read_bytes(address, len(data)) == data for address, data in _original_bytes().items()))


def test_stack_string_transaction_verifies_all_writes_before_success() -> None:
    binary = _binary()

    result = StackStringsPass._write_transactionally(binary, _transaction_writes())

    expect(result is True)
    expect(
        all(
            binary.read_bytes(address, len(replacement)) == replacement
            for address, replacement, _original in _transaction_writes()
        )
    )


def test_stack_string_transaction_fails_closed_when_rollback_cannot_be_verified() -> None:
    binary = _binary()
    binary.fail_write_number = 2
    binary.fail_restore_address = 0x30

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        StackStringsPass._write_transactionally(binary, _transaction_writes())


def test_stack_string_transaction_rejects_stale_preflight_bytes_without_writes() -> None:
    binary = _binary()
    binary.memory[0x10] = ord("X")
    before = bytes(binary.memory)

    result = StackStringsPass._write_transactionally(binary, _transaction_writes())

    expect(result is False)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == before)
