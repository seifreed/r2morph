"""Failure-injection coverage for transactional x86 import-obfuscation writes."""

from __future__ import annotations

from typing import Any

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_BASE = 0x1000
_CALL_1 = _BASE
_CALL_2 = _BASE + 0x10
_CAVE = _BASE + 0x40
_IMPORT = 0x2000
_CALL_BYTES = b"\xe8\x00\x00\x00\x00"
_STUB_BYTES = b"\xe9\x00\x00\x00\x00"
_MEMORY_SIZE = 0x100
_RESTORE_ATTEMPT = 2


class _MemoryBinary:
    def __init__(self, mode: str | None = None) -> None:
        self.memory = bytearray(b"\xcc" * _MEMORY_SIZE)
        self.memory[:5] = _CALL_BYTES
        self.memory[0x10:0x15] = _CALL_BYTES
        self.memory[0x40:0x50] = b"\x90" * 16
        self.mode = mode
        self.write_counts: dict[int, int] = {}

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = address - _BASE
        if offset < 0 or offset + size > len(self.memory):
            return b""
        return bytes(self.memory[offset : offset + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        count = self.write_counts.get(address, 0) + 1
        self.write_counts[address] = count
        offset = address - _BASE
        if address == _CAVE and count == 1 and self.mode == "partial-stub":
            self.memory[offset : offset + 2] = data[:2]
            return False
        if address == _CALL_2 and count == 1 and self.mode in {"partial-call", "rollback-failure"}:
            self.memory[offset : offset + 2] = data[:2]
            return False
        if address == _CALL_2 and count == 1 and self.mode == "later-site-failure":
            return False
        if address == _CALL_2 and count == _RESTORE_ATTEMPT and self.mode == "rollback-failure":
            return False
        self.memory[offset : offset + len(data)] = data
        return True


def _configured_pass(monkeypatch: pytest.MonkeyPatch) -> ImportTableObfuscationPass:
    mutation_pass = ImportTableObfuscationPass()
    monkeypatch.setattr(ImportTableObfuscationPass, "_has_elf_aarch64_exec_header", staticmethod(lambda _binary: False))
    monkeypatch.setattr(ImportTableObfuscationPass, "_is_elf_arm32_exec", classmethod(lambda _cls, _binary: False))
    monkeypatch.setattr(ImportTableObfuscationPass, "_is_arm64_target", lambda _self, _binary: False)
    monkeypatch.setattr(ImportTableObfuscationPass, "_is_armnt_target", lambda _self, _binary: False)
    monkeypatch.setattr(
        ImportTableObfuscationPass, "_is_arm32_macho_executable", classmethod(lambda _cls, _binary: False)
    )
    monkeypatch.setattr(
        ImportTableObfuscationPass,
        "_find_call_xrefs",
        lambda _self, _binary, _target: [
            {"from": _CALL_1},
            {"from": _CALL_2},
        ],
    )
    monkeypatch.setattr(
        ImportTableObfuscationPass,
        "_generate_jump_stub_x86_64",
        lambda _self, _binary, _target, _address: _STUB_BYTES,
    )
    return mutation_pass


def _run(binary: _MemoryBinary, mutation_pass: ImportTableObfuscationPass) -> Any:
    cave = CodeCave(_CAVE, 16, ".text", True)
    return mutation_pass._obfuscate_import(binary, {"name": "puts", "address": _IMPORT}, [cave], 0, "ELF")


def test_partial_stub_write_is_restored_and_not_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary("partial-stub")
    mutation_pass = _configured_pass(monkeypatch)
    before = bytes(binary.memory)

    result = _run(binary, mutation_pass)

    expect(result[0] is None, "partially written stub must not be reported as applied")
    expect(bytes(binary.memory) == before, "partially written stub was not restored")
    expect(not mutation_pass.get_records(), "failed stub write must not create a mutation record")


@pytest.mark.parametrize("mode", ["partial-call", "later-site-failure"])
def test_call_site_failure_restores_stub_and_all_call_sites(mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary(mode)
    mutation_pass = _configured_pass(monkeypatch)
    before = bytes(binary.memory)

    result = _run(binary, mutation_pass)

    expect(result[0] is None, "incomplete call-site set must not be reported as applied")
    expect(bytes(binary.memory) == before, "failed call-site set left changed code or stub bytes")
    expect(not mutation_pass.get_records(), "failed call-site set must not create a mutation record")


def test_unverifiable_call_rollback_restores_stub_and_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary("rollback-failure")
    mutation_pass = _configured_pass(monkeypatch)
    before_stub = binary.read_bytes(_CAVE, len(_STUB_BYTES))

    with pytest.raises(MutationRollbackError, match="call-site rollback"):
        _run(binary, mutation_pass)

    expect(
        binary.read_bytes(_CAVE, len(_STUB_BYTES)) == before_stub,
        "stub was not restored after call rollback failure",
    )
    expect(binary.read_bytes(_CALL_1, 5) == _CALL_BYTES, "earlier call site was not restored")
    expect(not mutation_pass.get_records(), "failed transaction must not create a mutation record")
