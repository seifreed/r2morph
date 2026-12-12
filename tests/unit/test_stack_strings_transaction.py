from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations import stack_strings
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.stack_strings import (
    StackStringsPass,
    _InstalledPayload,
    _PreparedRewrite,
    _StackBuild,
    _StringReference,
)
from tests.utils.assertions import expect

_SECOND_WRITE_INDEX = 2
_EXPECTED_CAVE_SIZE = 4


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


def test_stack_string_transaction_restores_write_that_raises_after_a_partial_write() -> None:
    binary = _binary()
    original_write = binary.write_bytes
    write_count = 0

    def raise_after_partial(address: int, data: bytes) -> bool:
        nonlocal write_count
        write_count += 1
        if write_count == _SECOND_WRITE_INDEX:
            partial_size = max(1, len(data) // 2)
            original_write(address, data[:partial_size])
            raise OSError("injected write failure")
        return original_write(address, data)

    binary.write_bytes = raise_after_partial  # type: ignore[method-assign]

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


def _record_rewrite(pass_: StackStringsPass) -> object:
    return pass_._record_mutation(
        function_address=0x70,
        start_address=0x50,
        end_address=0x53,
        original_bytes=b"site",
        mutated_bytes=b"SITE",
        original_disasm="call 0x10",
        mutated_disasm="jmp 0x10",
        mutation_kind="stack_strings",
    )


def _apply_transaction_writes(binary: _MemoryBinary) -> None:
    for address, replacement, _original in _transaction_writes():
        binary.write_bytes(address, replacement)


def test_stack_string_validation_rejection_restores_without_session_checkpoint() -> None:
    binary = _binary()
    _apply_transaction_writes(binary)
    pass_ = StackStringsPass()
    record = _record_rewrite(pass_)
    pass_._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False)
    )

    result = pass_._validate_rewrite(binary, record, _transaction_writes())

    expect(result is False)
    expect(all(binary.read_bytes(address, len(data)) == data for address, data in _original_bytes().items()))
    expect(pass_._records == [])
    expect(pass_._session is None)


def test_stack_string_validation_exception_restores_without_session_checkpoint() -> None:
    binary = _binary()
    _apply_transaction_writes(binary)
    pass_ = StackStringsPass()
    record = _record_rewrite(pass_)

    def fail_validation(_binary: object, _record: dict[str, object]) -> object:
        raise ValueError("injected validation failure")

    pass_._validation_manager = SimpleNamespace(validate_mutation=fail_validation)

    with pytest.raises(ValueError, match="injected validation failure"):
        pass_._validate_rewrite(binary, record, _transaction_writes())

    expect(all(binary.read_bytes(address, len(data)) == data for address, data in _original_bytes().items()))
    expect(pass_._records == [])
    expect(pass_._session is None)


def test_stack_string_validation_rejection_reports_unverifiable_rollback() -> None:
    binary = _binary()
    _apply_transaction_writes(binary)
    binary.fail_restore_address = 0x30
    pass_ = StackStringsPass()
    record = _record_rewrite(pass_)
    pass_._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False)
    )

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        pass_._validate_rewrite(binary, record, _transaction_writes())

    expect(pass_._records == [])


def test_install_rewrite_rolls_back_validator_rejection_without_checkpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _binary()
    allocation = SimpleNamespace(address=0x10, size=4)

    class _Injector:
        def __init__(self, _binary: _MemoryBinary, *, min_cave_size: int) -> None:
            expect(min_cave_size == _EXPECTED_CAVE_SIZE)

        def find_cave_for_code(self, _size: int, *, require_executable: bool) -> object:
            expect(require_executable is True)
            return object()

        def allocate_from_cave(self, _cave: object, _size: int, *, alignment: int) -> object:
            expect(alignment == 1)
            return allocation

    monkeypatch.setattr(stack_strings, "CodeCaveInjector", _Injector)
    pass_ = StackStringsPass()
    payload = _InstalledPayload(
        actual=b"CAVE",
        original_cave=b"cave",
        original_site=b"site",
        patched_site=b"SITE",
    )
    monkeypatch.setattr(pass_, "_install_payload", lambda *_args: payload)
    pass_._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, _record: SimpleNamespace(passed=False)
    )
    prepared = _PreparedRewrite(
        string_address=0x30,
        original_string=b"text",
        reference=_StringReference(
            function_address=0x70,
            reference_address=0x50,
            reference_text="call 0x10",
            register="rax",
            call_target=0x10,
            continuation=0x54,
            span=4,
            transfer_kind="call",
        ),
        build=_StackBuild(
            original_data=b"text",
            encoded_data=b"TEXT",
            key=0,
            shift=0,
            junk_offsets=(),
        ),
        provisional=b"CAVE",
    )

    result = pass_._install_rewrite(binary, prepared)

    expect(result is False)
    expect(all(binary.read_bytes(address, len(data)) == data for address, data in _original_bytes().items()))
    expect(pass_._records == [])
    expect(pass_._session is None)
