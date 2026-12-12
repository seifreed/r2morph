"""Failure-injection tests for AntiDisassembly cave writes and validation rollback."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations import anti_disassembly
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.anti_disassembly_snippets import TRAMPOLINE_X64
from r2morph.mutations.base import MutationRollbackError
from tests.utils.assertions import expect

_CAVE_ADDRESS = 0x1000
_FUNCTION_ADDRESS = 0x2000
_RESTORE_WRITE_CALL = 2


class _MemoryBinary:
    def __init__(self, *, partial_first_write: bool = False, fail_restore: bool = False) -> None:
        self.memory: dict[int, int] = {}
        self.writes: list[tuple[int, bytes]] = []
        self.partial_first_write = partial_first_write
        self.fail_restore = fail_restore
        self._write_count = 0

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "ELF64", "arch": "x86_64", "bits": 64}

    def get_functions(self) -> list[dict[str, int]]:
        return [{"addr": _FUNCTION_ADDRESS, "size": 0x100}]

    def get_basic_blocks(self, _address: int) -> list[dict[str, int]]:
        return [{"addr": _FUNCTION_ADDRESS, "size": 0x20}]

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        return []

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.memory.get(address + offset, 0) for offset in range(size))

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        if self.partial_first_write and self._write_count == 1:
            if data:
                self.memory[address] = data[0]
            self.writes.append((address, bytes(data)))
            return False
        if self.fail_restore and self._write_count == _RESTORE_WRITE_CALL:
            self.writes.append((address, bytes(data)))
            return False
        for offset, value in enumerate(data):
            self.memory[address + offset] = value
        self.writes.append((address, bytes(data)))
        return True


class _MemoryCaveInjector:
    def __init__(self, _binary: Any, min_cave_size: int) -> None:
        self._min_cave_size = min_cave_size

    def find_executable_caves(self, _size: int) -> list[Any]:
        return [SimpleNamespace(address=_CAVE_ADDRESS, size=0x100)]

    def allocate_from_cave(self, cave: Any, size: int, alignment: int) -> Any:
        expect(alignment == 1 and size == self._min_cave_size)
        return SimpleNamespace(address=cave.address)


class _RejectingValidator:
    def capture_structural_baseline(self, _binary: Any, _address: int) -> dict[str, Any]:
        return {}

    def validate_mutation(self, _binary: Any, _mutation: dict[str, Any]) -> Any:
        return SimpleNamespace(passed=False)


def _install_memory_cave(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(anti_disassembly, "CodeCaveInjector", _MemoryCaveInjector)
    monkeypatch.setattr(anti_disassembly.random, "random", lambda: 0.0)
    monkeypatch.setattr(anti_disassembly.random, "choice", lambda options: options[0])


def test_anti_disassembly_restores_partial_cave_write(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_memory_cave(monkeypatch)
    binary = _MemoryBinary(partial_first_write=True)
    mutation_pass = AntiDisassemblyPass()

    result = mutation_pass._inject_snippet(binary, TRAMPOLINE_X64[0])

    expect(result is None)
    snippet_size = len(bytes.fromhex(TRAMPOLINE_X64[0].bytes_hex))
    expect(binary.read_bytes(_CAVE_ADDRESS, snippet_size) == b"\x00" * snippet_size)


def test_anti_disassembly_raises_when_partial_write_cannot_be_restored(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_memory_cave(monkeypatch)
    binary = _MemoryBinary(partial_first_write=True, fail_restore=True)
    mutation_pass = AntiDisassemblyPass()

    with pytest.raises(MutationRollbackError):
        mutation_pass._inject_snippet(binary, TRAMPOLINE_X64[0])


def test_validator_rejection_restores_cave_without_session_checkpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_memory_cave(monkeypatch)
    binary = _MemoryBinary()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1})
    mutation_pass.bind_runtime(validation_manager=_RejectingValidator())
    mutation_pass._get_snippets_for_arch = lambda _arch: [TRAMPOLINE_X64[0]]

    result = mutation_pass.apply(binary)

    expect(result["total_injections"] == 0)
    snippet_size = len(bytes.fromhex(TRAMPOLINE_X64[0].bytes_hex))
    expect(binary.read_bytes(_CAVE_ADDRESS, snippet_size) == b"\x00" * snippet_size)
    expect(mutation_pass.get_records() == [])
