"""Failure-injection and LOOP-width tests for ShortJumpPatching."""

from __future__ import annotations

from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_ADDRESS = 0x1000
_FUNCTION_ADDRESS = _ADDRESS
_ORIGINAL = bytes.fromhex("0f85aabb")
_REPLACEMENT = bytes.fromhex("eb029090")
_INSTRUCTION = {"addr": _ADDRESS, "size": len(_ORIGINAL), "mnemonic": "jne", "disasm": "jne 0x2000"}
_READBACK_CALL = 2
_LoopCase = tuple[int, bytes, str, str, str, str]


class _MemoryBinary:
    def __init__(self, *, write_mode: str | None = None, readback_error: bool = False) -> None:
        self.memory = bytearray(_ORIGINAL)
        self.write_mode = write_mode
        self.write_count = 0
        self.read_count = 0
        self.readback_error = readback_error

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(_ADDRESS <= address <= _ADDRESS + len(self.memory), f"unexpected read address {address:#x}")
        self.read_count += 1
        if self.readback_error and self.read_count == _READBACK_CALL:
            raise OSError("readback unavailable")
        offset = address - _ADDRESS
        return bytes(self.memory[offset : offset + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        expect(_ADDRESS <= address <= _ADDRESS + len(self.memory), f"unexpected write address {address:#x}")
        self.write_count += 1
        offset = address - _ADDRESS
        if self.write_count == 1 and self.write_mode in {"partial-false", "corrupt-true", "rollback-fails"}:
            self.memory[offset : offset + 1] = data[:1]
            return self.write_mode == "corrupt-true"
        if self.write_count > 1 and self.write_mode == "rollback-fails":
            return False
        self.memory[offset : offset + len(data)] = data
        return True

    def reload(self) -> None:
        return None


class _AssemblyBinary:
    def __init__(self, bits: int, encoded: bytes) -> None:
        self.bits = bits
        self.encoded = encoded
        self.assembly: list[str] = []

    def get_arch_info(self) -> dict[str, int]:
        return {"bits": self.bits}

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _ADDRESS and size == len(self.encoded))
        return self.encoded

    def assemble(self, instruction: str, function_addr: int) -> bytes:
        expect(function_addr >= _ADDRESS)
        self.assembly.append(instruction)
        if instruction.startswith("lea "):
            return b"\x48\x8d\x49\xff" if instruction.startswith("lea rcx") else b"\x8d\x49\xff"
        if instruction.startswith(("jrcxz ", "jecxz ")):
            return b"\xe3\x05"
        if instruction.startswith("jmp "):
            return b"\xe9\x00\x00\x00\x00"
        if instruction.startswith("jz "):
            return b"\x0f\x84\x00\x00\x00\x00"
        if instruction.startswith("jnz "):
            return b"\x0f\x85\x00\x00\x00\x00"
        return b""


def _write(binary: _MemoryBinary, mutation_pass: ShortJumpPatchingPass) -> bool:
    return mutation_pass._write_patch(
        binary,
        _FUNCTION_ADDRESS,
        _INSTRUCTION,
        (_REPLACEMENT, "jne 0x1004", "jmp 0x2000", "0x2000"),
    )


@pytest.mark.parametrize("write_mode", ["partial-false", "corrupt-true"])
def test_failed_or_corrupt_patch_write_restores_exact_original_bytes(write_mode: str) -> None:
    binary = _MemoryBinary(write_mode=write_mode)
    mutation_pass = ShortJumpPatchingPass()

    applied = _write(binary, mutation_pass)

    expect(not applied)
    expect(bytes(binary.memory) == _ORIGINAL)
    expect(not mutation_pass.get_records())


def test_unverifiable_rollback_raises_mutation_rollback_error() -> None:
    binary = _MemoryBinary(write_mode="rollback-fails")

    with pytest.raises(MutationRollbackError, match="Short-jump rollback could not verify original bytes"):
        _write(binary, ShortJumpPatchingPass())


def test_readback_error_restores_bytes_before_propagating() -> None:
    binary = _MemoryBinary(readback_error=True)

    with pytest.raises(OSError, match="readback unavailable"):
        _write(binary, ShortJumpPatchingPass())

    expect(bytes(binary.memory) == _ORIGINAL)


def test_successful_write_records_exact_verified_patch_bytes() -> None:
    binary = _MemoryBinary()
    mutation_pass = ShortJumpPatchingPass()

    expect(_write(binary, mutation_pass))

    expect(bytes(binary.memory) == _REPLACEMENT)
    records = mutation_pass.get_records()
    expect(len(records) == 1)
    expect(records[0].mutated_bytes == _REPLACEMENT.hex())


class _SlackBinary(_MemoryBinary):
    def __init__(self, *, references: set[int] | None = None, xref_error: bool = False) -> None:
        super().__init__()
        self.memory = bytearray(b"\x75\x02\x90\x90")
        self.references = references or set()
        self.xref_error = xref_error

    def get_xrefs_to(self, address: int) -> list[dict[str, int]]:
        if self.xref_error:
            raise RuntimeError("xref lookup unavailable")
        return [{"from": 0x3000, "to": address}] if address in self.references else []


def _write_with_slack(binary: _SlackBinary) -> bool:
    instruction = {"addr": _ADDRESS, "size": 2, "mnemonic": "jne", "disasm": "jne 0x2000"}
    return ShortJumpPatchingPass()._write_patch(
        binary,
        _FUNCTION_ADDRESS,
        instruction,
        (_REPLACEMENT, "jne 0x1004", "jmp 0x2000", "0x2000"),
    )


def test_short_jump_expansion_rejects_referenced_nop_slack_before_write() -> None:
    binary = _SlackBinary(references={_ADDRESS + 2})

    applied = _write_with_slack(binary)

    expect(not applied)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == b"\x75\x02\x90\x90")


def test_short_jump_expansion_fails_closed_when_slack_xrefs_are_unavailable() -> None:
    binary = _SlackBinary(xref_error=True)

    applied = _write_with_slack(binary)

    expect(not applied)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == b"\x75\x02\x90\x90")


def test_short_jump_expansion_accepts_unreferenced_nop_slack() -> None:
    binary = _SlackBinary()
    mutation_pass = ShortJumpPatchingPass()
    instruction = {"addr": _ADDRESS, "size": 2, "mnemonic": "jne", "disasm": "jne 0x2000"}

    applied = mutation_pass._write_patch(
        binary,
        _FUNCTION_ADDRESS,
        instruction,
        (_REPLACEMENT, "jne 0x1004", "jmp 0x2000", "0x2000"),
    )

    expect(applied)
    expect(bytes(binary.memory) == _REPLACEMENT)
    expect(len(mutation_pass.get_records()) == 1)


@pytest.mark.parametrize(
    "case",
    [
        (64, b"\xe0\x00", "loop", "lea rcx, [rcx - 1]", "jrcxz", "jmp"),
        (64, b"\x67\xe0\x00", "loope", "lea ecx, [ecx - 1]", "jecxz", "jz"),
        (32, b"\xe0\x00", "loopne", "lea ecx, [ecx - 1]", "jecxz", "jnz"),
        (64, b"\x66\x67\xe0\x00", "loopne", "lea ecx, [ecx - 1]", "jecxz", "jnz"),
    ],
)
def test_loop_patch_preserves_counter_width(case: _LoopCase) -> None:
    bits, encoded, mnemonic, expected_prefix, expected_guard, expected_condition = case
    binary = _AssemblyBinary(bits, encoded)
    instruction = {"addr": _ADDRESS, "size": len(encoded), "mnemonic": mnemonic, "jump": 0x2000}

    patch = ShortJumpPatchingPass()._assemble_standard_patch(binary, _ADDRESS, instruction, mnemonic)

    expect(patch is not None)
    expect(binary.assembly[0] == expected_prefix)
    expect(binary.assembly[2].startswith(f"{expected_guard} "))
    expect(binary.assembly[1].startswith(f"{expected_condition} "))


def test_loop_patch_rejects_unsupported_sixteen_bit_counter_width() -> None:
    binary = _AssemblyBinary(32, b"\x67\xe0\x00")
    instruction = {"addr": _ADDRESS, "size": 3, "mnemonic": "loop", "jump": 0x2000}

    patch = ShortJumpPatchingPass()._assemble_standard_patch(binary, _ADDRESS, instruction, "loop")

    expect(patch is None)
    expect(not binary.assembly)


def test_loop_patch_fails_closed_when_instruction_bytes_are_unavailable() -> None:
    class _Unreadable(_AssemblyBinary):
        def read_bytes(self, address: int, size: int) -> bytes:
            return b""

    binary: Any = _Unreadable(64, b"\xe0\x00")
    instruction = {"addr": _ADDRESS, "size": 2, "mnemonic": "loope", "jump": 0x2000}

    expect(ShortJumpPatchingPass()._assemble_standard_patch(binary, _ADDRESS, instruction, "loope") is None)
