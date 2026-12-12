"""Transactional write behavior for instruction substitution."""

from __future__ import annotations

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass, _SubstitutionChoice
from tests.utils.assertions import expect

_ADDRESS = 0x401000
_PARTIAL_WRITE_LENGTH = 2
_EXPECTED_WRITE_CALLS = 2
_ORIGINAL = b"\x8b\xc0\x90\x90"
_REPLACEMENT = b"\x31\xc0\x90\x90"
_FUNCTION = {"addr": _ADDRESS}
_INSTRUCTION = {"addr": _ADDRESS, "size": len(_ORIGINAL), "disasm": "mov eax, eax"}
_CHOICE = _SubstitutionChoice(
    original_pattern="mov eax, eax",
    equivalents=("mov eax, eax", "xor eax, eax"),
    group_index=0,
    replacement="xor eax, eax",
    arch_family="x86",
)


class _MemoryBinary:
    def __init__(self, *, fail_restore: bool = False, raise_after_partial: bool = False) -> None:
        self.data = bytearray(_ORIGINAL)
        self.fail_restore = fail_restore
        self.raise_after_partial = raise_after_partial
        self.write_calls = 0

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS)
        return bytes(self.data[:size])

    def assemble(self, instruction: str, function_address: int) -> bytes | None:
        expect(function_address == _ADDRESS)
        return _REPLACEMENT if instruction == "xor eax, eax" else None

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(address == _ADDRESS)
        self.write_calls += 1
        if self.write_calls == 1:
            self.data[:_PARTIAL_WRITE_LENGTH] = data[:_PARTIAL_WRITE_LENGTH]
            if self.raise_after_partial:
                raise OSError("injected partial instruction write")
            return False
        if self.fail_restore:
            return False
        self.data[: len(data)] = data
        return True


def _apply(binary: _MemoryBinary) -> bool:
    mutation_pass = InstructionSubstitutionPass({"probability": 1.0, "force_different": True, "seed": 1337})
    return mutation_pass._apply_equivalent(binary, _FUNCTION, _INSTRUCTION, _CHOICE)


def test_partial_instruction_write_is_restored_and_skipped() -> None:
    binary = _MemoryBinary()

    expect(not _apply(binary))
    expect(bytes(binary.data) == _ORIGINAL)
    expect(binary.write_calls == _EXPECTED_WRITE_CALLS)


def test_instruction_write_exception_is_restored_and_preserved() -> None:
    binary = _MemoryBinary(raise_after_partial=True)

    with pytest.raises(OSError, match="injected partial instruction write"):
        _apply(binary)

    expect(bytes(binary.data) == _ORIGINAL)
    expect(binary.write_calls == _EXPECTED_WRITE_CALLS)


def test_unverifiable_instruction_write_rollback_raises() -> None:
    binary = _MemoryBinary(fail_restore=True)

    with pytest.raises(MutationRollbackError, match="Instruction-substitution rollback"):
        _apply(binary)

    expect(bytes(binary.data) != _ORIGINAL)
    expect(binary.write_calls == _EXPECTED_WRITE_CALLS)
