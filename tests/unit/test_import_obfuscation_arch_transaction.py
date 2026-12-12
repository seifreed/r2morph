"""Failure-injection coverage for ARM import rewrite transactions."""

from __future__ import annotations

from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_BASE = 0x1000
_CALLS = (_BASE + 0x100, _BASE + 0x110)
_IMPORT = _BASE + 0x300
_STUB = _BASE + 0x200
_READBACK_FAILURE_ATTEMPT = 2


class _MemoryBinary:
    def __init__(self) -> None:
        self.memory = bytearray(b"\x00" * 0x1000)
        self.writes: dict[int, int] = {}
        self.fail_address: int | None = None
        self.fail_mode: str | None = None
        self.fail_read_address: int | None = None
        self.read_counts: dict[int, int] = {}

    def read_bytes(self, address: int, size: int) -> bytes:
        count = self.read_counts.get(address, 0) + 1
        self.read_counts[address] = count
        if address == self.fail_read_address and count == _READBACK_FAILURE_ATTEMPT:
            raise OSError("simulated readback failure")
        offset = address - _BASE
        return bytes(self.memory[offset : offset + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        count = self.writes.get(address, 0) + 1
        self.writes[address] = count
        offset = address - _BASE
        if address == self.fail_address and count == 1:
            if self.fail_mode == "partial":
                self.memory[offset : offset + 2] = data[:2]
                return False
            if self.fail_mode == "raise":
                self.memory[offset : offset + 2] = data[:2]
                raise OSError("simulated partial write")
        self.memory[offset : offset + len(data)] = data
        return True


def _call_encoding(arch: str, address: int, target: int) -> bytes:
    if arch == "a32":
        encoded = ImportTableObfuscationPass._encode_arm32_branch(address, target, link=True)
    elif arch == "thumb":
        encoded = ImportTableObfuscationPass._encode_thumb_wide_branch(address, target, link=True)
    else:
        encoded = ImportTableObfuscationPass._encode_arm64_branch(address, target, link=True)
    if encoded is None:
        raise ValueError(f"cannot encode {arch} test branch")
    return encoded


@pytest.mark.parametrize("arch", ["a32", "thumb", "a64"])
@pytest.mark.parametrize("failure", ["partial", "raise"])
def test_arm_callsite_failure_restores_current_and_prior_writes(arch: str, failure: str) -> None:
    binary = _MemoryBinary()
    originals = [_call_encoding(arch, call, _IMPORT) for call in _CALLS]
    for call, original in zip(_CALLS, originals, strict=True):
        offset = call - _BASE
        binary.memory[offset : offset + len(original)] = original
    binary.fail_address = _CALLS[1]
    binary.fail_mode = failure
    before = bytes(binary.memory)
    xrefs = [{"from": call, "_import_target": _IMPORT} for call in _CALLS]
    mutation_pass = ImportTableObfuscationPass()

    if arch == "a32":
        result = mutation_pass._patch_arm32_call_sites(binary, xrefs, _STUB)
    elif arch == "thumb":
        result = mutation_pass._patch_armnt_call_sites(binary, xrefs, _STUB)
    else:
        result = mutation_pass._patch_arm64_call_sites(binary, xrefs, _STUB)

    expect(result == 0, f"failed transaction reported {result} call sites")
    expect(bytes(binary.memory) == before, f"{arch} {failure} failure left partial call-site changes")


@pytest.mark.parametrize("arch", ["a32", "thumb", "a64"])
def test_arm_callsite_preflight_rejects_wrong_import_target_without_writes(arch: str) -> None:
    binary = _MemoryBinary()
    original = _call_encoding(arch, _CALLS[0], _IMPORT)
    offset = _CALLS[0] - _BASE
    binary.memory[offset : offset + len(original)] = original
    before = bytes(binary.memory)
    xrefs = [{"from": _CALLS[0], "_import_target": _IMPORT + 4}]
    mutation_pass = ImportTableObfuscationPass()

    if arch == "a32":
        result = mutation_pass._patch_arm32_call_sites(binary, xrefs, _STUB)
    elif arch == "thumb":
        result = mutation_pass._patch_armnt_call_sites(binary, xrefs, _STUB)
    else:
        result = mutation_pass._patch_arm64_call_sites(binary, xrefs, _STUB)

    expect(result == 0 and not binary.writes, f"{arch} preflight wrote before rejecting mismatched target")
    expect(bytes(binary.memory) == before, f"{arch} preflight changed bytes")


@pytest.mark.parametrize("arch", ["a32", "thumb", "a64"])
def test_arm_callsite_readback_exception_rolls_back_every_site(arch: str) -> None:
    binary = _MemoryBinary()
    for call in _CALLS:
        original = _call_encoding(arch, call, _IMPORT)
        offset = call - _BASE
        binary.memory[offset : offset + len(original)] = original
    binary.fail_read_address = _CALLS[1]
    before = bytes(binary.memory)
    xrefs = [{"from": call, "_import_target": _IMPORT} for call in _CALLS]
    mutation_pass = ImportTableObfuscationPass()

    if arch == "a32":
        result = mutation_pass._patch_arm32_call_sites(binary, xrefs, _STUB)
    elif arch == "thumb":
        result = mutation_pass._patch_armnt_call_sites(binary, xrefs, _STUB)
    else:
        result = mutation_pass._patch_arm64_call_sites(binary, xrefs, _STUB)

    expect(result == 0, f"{arch} readback exception reported a successful patch")
    expect(bytes(binary.memory) == before, f"{arch} readback exception left partial call-site changes")


@pytest.mark.parametrize("failure", ["partial", "raise"])
def test_elf_arm32_stub_write_restores_partial_cave(failure: str) -> None:
    binary = _MemoryBinary()
    cave = CodeCave(_STUB, 16, ".text", True)
    stub = b"\x01\x02\x03\x04"
    original = b"\x90" * len(stub)
    offset = _STUB - _BASE
    binary.memory[offset : offset + len(stub)] = original
    binary.fail_address = _STUB
    binary.fail_mode = failure
    before = bytes(binary.memory)

    address, next_index, saved = ImportTableObfuscationPass._allocate_elf_arm32_stub(binary, [cave], 0, stub)

    expect(address is None and next_index == 1 and saved == b"", "failed ELF ARM32 stub write was accepted")
    expect(bytes(binary.memory) == before, "failed ELF ARM32 stub write left modified cave bytes")


def test_arch_transaction_raises_if_rollback_cannot_be_verified() -> None:
    class _RollbackFailure(_MemoryBinary):
        def write_bytes(self, address: int, data: bytes) -> bool:
            if address == _CALLS[1] and self.writes.get(address, 0) >= 1:
                self.writes[address] = self.writes.get(address, 0) + 1
                return False
            return super().write_bytes(address, data)

    binary: Any = _RollbackFailure()
    for call in _CALLS:
        original = _call_encoding("a64", call, _IMPORT)
        offset = call - _BASE
        binary.memory[offset : offset + len(original)] = original
    binary.fail_address = _CALLS[1]
    binary.fail_mode = "partial"

    with pytest.raises(MutationRollbackError, match="call-site rollback"):
        ImportTableObfuscationPass()._patch_arm64_call_sites(
            binary, [{"from": call, "_import_target": _IMPORT} for call in _CALLS], _STUB
        )
