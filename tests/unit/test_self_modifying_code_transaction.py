from __future__ import annotations

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FUNCTION_ADDRESS = 0x1000
_CAVE_ADDRESS = 0x2000
_ORIGINAL_FUNCTION = b"ENTRYBODY!"
_ENCRYPTED_BODY = b"CRYPT"
_STUB = b"DECRYPTOR"
_TARGET_FUNCTION = b"ENTRYBODY"
_TARGET_ENCRYPTED_BODY = _TARGET_FUNCTION[4:]
_TARGET_WRITERS = (
    "_write_transformation_elf_arm32",
    "_write_transformation_macho_arm32",
    "_write_transformation_elf_arm64",
    "_write_transformation_pe_arm64",
    "_write_transformation_macho_arm64",
    "_write_transformation_pe_armnt",
)


class _MemoryBinary:
    def __init__(self) -> None:
        self.memory: dict[int, int] = {}
        self.write_calls: list[tuple[int, bytes]] = []
        self.failures: dict[int, tuple[int, bool]] = {}
        self._write_count = 0
        self._seed(_FUNCTION_ADDRESS, _ORIGINAL_FUNCTION)
        self._seed(_CAVE_ADDRESS, b"." * len(_STUB))

    def _seed(self, address: int, data: bytes) -> None:
        self.memory.update({address + index: byte for index, byte in enumerate(data)})

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.memory.get(address + index, 0) for index in range(size))

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        self.write_calls.append((address, data))
        failure = self.failures.get(self._write_count)
        if failure is not None:
            partial_size, return_value = failure
            self._seed(address, data[:partial_size])
            return return_value
        self._seed(address, data)
        return True


def _install(binary: _MemoryBinary) -> bytes | None:
    return SelfModifyingCodePass._write_transformation(
        binary,
        _FUNCTION_ADDRESS,
        _CAVE_ADDRESS,
        _STUB,
        _ENCRYPTED_BODY,
        _ORIGINAL_FUNCTION,
    )


def _assert_original_regions(binary: _MemoryBinary) -> None:
    expect_bytes = _ORIGINAL_FUNCTION
    expect(binary.read_bytes(_FUNCTION_ADDRESS, len(expect_bytes)) == expect_bytes, "function bytes were not restored")
    expect(binary.read_bytes(_CAVE_ADDRESS, len(_STUB)) == b"." * len(_STUB), "cave bytes were not restored")


@pytest.mark.parametrize("write_result", [False, True])
@pytest.mark.parametrize("failing_write", [1, 2, 3])
def test_partial_or_unverified_write_restores_all_attempted_regions(failing_write: int, write_result: bool) -> None:
    binary = _MemoryBinary()
    binary.failures[failing_write] = (1, write_result)

    expect(_install(binary) is None, "partial write unexpectedly succeeded")

    _assert_original_regions(binary)
    expected_rollback_order = {
        1: [_CAVE_ADDRESS],
        2: [_FUNCTION_ADDRESS + 5, _CAVE_ADDRESS],
        3: [_FUNCTION_ADDRESS, _FUNCTION_ADDRESS + 5, _CAVE_ADDRESS],
    }
    expect(
        [address for address, _ in binary.write_calls[failing_write:]] == expected_rollback_order[failing_write],
        "regions were not restored in reverse write order",
    )


def test_complete_write_returns_entry_jump_and_preserves_requested_payloads() -> None:
    binary = _MemoryBinary()

    jump = _install(binary)

    expect(jump is not None and jump.startswith(b"\xe9"), "entry jump was not returned")
    expect(binary.read_bytes(_FUNCTION_ADDRESS, 5) == jump, "entry jump was not installed")
    expect(
        binary.read_bytes(_FUNCTION_ADDRESS + 5, len(_ENCRYPTED_BODY)) == _ENCRYPTED_BODY,
        "encrypted body was not installed",
    )
    expect(binary.read_bytes(_CAVE_ADDRESS, len(_STUB)) == _STUB, "decryptor stub was not installed")


def test_failed_entry_rollback_raises_instead_of_leaving_a_silent_partial_binary() -> None:
    binary = _MemoryBinary()
    binary.failures[3] = (1, False)
    binary.failures[4] = (0, False)

    with pytest.raises(MutationRollbackError, match="binary must not be saved"):
        _install(binary)

    expect(
        binary.read_bytes(_FUNCTION_ADDRESS, 5) != _ORIGINAL_FUNCTION[:5],
        "the simulated rollback failure unexpectedly restored the entry bytes",
    )
    expect(
        binary.read_bytes(_FUNCTION_ADDRESS + 5, len(_ENCRYPTED_BODY)) == _ORIGINAL_FUNCTION[5:],
        "body bytes were not restored after the entry rollback failure",
    )
    expect(
        binary.read_bytes(_CAVE_ADDRESS, len(_STUB)) == b"." * len(_STUB),
        "cave bytes were not restored after the entry rollback failure",
    )


def test_stale_function_snapshot_is_rejected_without_writes() -> None:
    binary = _MemoryBinary()
    binary._seed(_FUNCTION_ADDRESS, b"CHANGED!!")

    expect(_install(binary) is None, "stale function bytes were unexpectedly modified")
    expect(not binary.write_calls, "stale function snapshot caused writes")


@pytest.mark.parametrize("writer_name", _TARGET_WRITERS)
@pytest.mark.parametrize("failing_write", [1, 2, 3])
def test_target_writer_partial_write_rolls_back_every_attempted_range(writer_name: str, failing_write: int) -> None:
    binary = _MemoryBinary()
    binary._seed(_FUNCTION_ADDRESS, _TARGET_FUNCTION)
    binary.failures[failing_write] = (1, False)

    result = getattr(SelfModifyingCodePass, writer_name)(
        binary,
        _FUNCTION_ADDRESS,
        _CAVE_ADDRESS,
        _STUB,
        _TARGET_ENCRYPTED_BODY,
        _TARGET_FUNCTION,
    )

    expect(result is None, f"{writer_name} accepted an unverified partial write")
    expect(binary.read_bytes(_FUNCTION_ADDRESS, len(_TARGET_FUNCTION)) == _TARGET_FUNCTION, "function was not restored")
    expect(binary.read_bytes(_CAVE_ADDRESS, len(_STUB)) == b"." * len(_STUB), "cave was not restored")


@pytest.mark.parametrize("writer_name", _TARGET_WRITERS)
def test_target_writer_stops_and_rolls_back_if_entry_install_fails(writer_name: str) -> None:
    binary = _MemoryBinary()
    binary._seed(_FUNCTION_ADDRESS, _TARGET_FUNCTION)
    binary.failures[3] = (1, False)
    binary.failures[4] = (0, False)

    with pytest.raises(MutationRollbackError, match="binary must not be saved"):
        getattr(SelfModifyingCodePass, writer_name)(
            binary,
            _FUNCTION_ADDRESS,
            _CAVE_ADDRESS,
            _STUB,
            _TARGET_ENCRYPTED_BODY,
            _TARGET_FUNCTION,
        )

    expect(
        binary.read_bytes(_FUNCTION_ADDRESS, len(_TARGET_FUNCTION)) != _TARGET_FUNCTION,
        "the simulated entry rollback failure unexpectedly restored the function",
    )
    expect(binary.read_bytes(_CAVE_ADDRESS, len(_STUB)) == b"." * len(_STUB), "cave rollback was skipped")
