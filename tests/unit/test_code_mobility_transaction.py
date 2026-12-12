"""Failure-injection coverage for generic CodeMobility writes."""

from __future__ import annotations

from typing import Any, cast

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests._doubles.in_memory_mobility_binary import InMemoryMobilityBinary
from tests.utils.assertions import expect

_ENTRY = 0x1000
_ENTRY_SIZE = 64
_CAVE = 0x2000
_CAVE_SIZE = 128
_FUNCTIONS = [{"addr": _ENTRY, "size": _ENTRY_SIZE}]
_BLOCKS = [{"addr": _ENTRY, "size": 32, "type": "function", "jump": None, "fail": None}]
_DISASM = [{"offset": _ENTRY, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"}]
_SECTIONS = [{"name": ".x", "vaddr": _CAVE, "vsize": _CAVE_SIZE, "perm": "r-x"}]


class _PartialWriteBinary(InMemoryMobilityBinary):
    def __init__(
        self,
        *,
        failed_address: int,
        failure_returns_success: bool = False,
        fail_restore_address: int | None = None,
    ) -> None:
        super().__init__(
            regions={_ENTRY: b"\xcc" * _ENTRY_SIZE, _CAVE: b"\x90" * _CAVE_SIZE},
            functions=_FUNCTIONS,
            blocks=_BLOCKS,
            disasm=_DISASM,
            sections=_SECTIONS,
        )
        self.failed_address = failed_address
        self.failure_returns_success = failure_returns_success
        self.fail_restore_address = fail_restore_address
        self._failure_injected = False
        self._partial_failure_written = False
        self.write_history: list[tuple[int, bytes]] = []

    def write_bytes(self, addr: int, data: bytes) -> bool:
        self.write_history.append((addr, bytes(data)))
        if self._failure_injected and addr == self.fail_restore_address:
            return False
        if addr == self.failed_address and not self._failure_injected:
            self._failure_injected = True
            partial_length = max(1, len(data) // 2)
            super().write_bytes(addr, data[:partial_length])
            self._partial_failure_written = True
            return self.failure_returns_success
        return super().write_bytes(addr, data)


def _apply(binary: InMemoryMobilityBinary) -> tuple[dict[str, int], CodeMobilityPass]:
    mutation_pass = CodeMobilityPass({"probability": 1.0, "preserve_order": True, "seed": 31})
    return mutation_pass.apply(binary), mutation_pass


def _original_bytes(binary: InMemoryMobilityBinary) -> tuple[bytes, bytes]:
    return binary.read_bytes(_ENTRY, _ENTRY_SIZE), binary.read_bytes(_CAVE, _CAVE_SIZE)


class _ElfX8664MobilityBinary(InMemoryMobilityBinary):
    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "ELF", "arch": "x86", "bits": 64, "endian": "little"}


class _ElfX8664MobilityR2:
    def __init__(
        self,
        binary: InMemoryMobilityBinary,
        *,
        xrefs: dict[int, list[dict[str, int]]] | None,
        unreadable: bool,
    ) -> None:
        self._binary = binary
        self._original_r2 = binary.r2
        self._xrefs = xrefs or {}
        self._unreadable = unreadable

    def cmd(self, command: str) -> str:
        return self._original_r2.cmd(command)

    def cmdj(self, command: str) -> Any:
        if command == "ij":
            return {"core": {"type": "EXEC (Executable file)"}}
        if command == "aflj":
            return []
        if command.startswith("axtj @ "):
            if self._unreadable:
                return None
            address = int(command.rsplit("0x", 1)[1], 16)
            return self._xrefs.get(address, [])
        return []


def _elf_x86_64_binary(
    *, xrefs: dict[int, list[dict[str, int]]] | None = None, unreadable: bool = False
) -> InMemoryMobilityBinary:
    binary = _ElfX8664MobilityBinary(
        regions={_ENTRY: b"\xcc" * _ENTRY_SIZE, _CAVE: b"\x90" * _CAVE_SIZE},
        functions=_FUNCTIONS,
        blocks=_BLOCKS,
        disasm=[{"offset": _ENTRY + offset, "size": 1, "bytes": "90", "disasm": "nop"} for offset in range(32)],
        sections=_SECTIONS,
    )
    cast(Any, binary).r2 = _ElfX8664MobilityR2(binary, xrefs=xrefs, unreadable=unreadable)
    return binary


def test_partial_cave_write_is_rolled_back_before_skipping_block() -> None:
    binary = _PartialWriteBinary(failed_address=_CAVE)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_elf_x86_64_skips_block_with_interior_incoming_reference() -> None:
    target = _ENTRY + 8
    binary = _elf_x86_64_binary(xrefs={target: [{"from": _ENTRY + 48, "to": target}]})
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_elf_x86_64_fails_closed_when_interior_xref_data_is_unavailable() -> None:
    binary = _elf_x86_64_binary(unreadable=True)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_elf_x86_64_allows_entry_reference_when_interior_is_unreferenced() -> None:
    binary = _elf_x86_64_binary(xrefs={_ENTRY: [{"from": _ENTRY + 48, "to": _ENTRY}]})

    result, _ = _apply(binary)

    expect(result["blocks_moved"] == 1)


def test_architecture_transaction_preflights_all_regions_without_checkpoint() -> None:
    binary = InMemoryMobilityBinary(
        regions={_ENTRY: b"\xcc" * _ENTRY_SIZE, _CAVE: b"\x90" * _CAVE_SIZE},
        functions=_FUNCTIONS,
        blocks=_BLOCKS,
        disasm=_DISASM,
        sections=_SECTIONS,
    )
    original_entry = binary.read_bytes(_ENTRY, 4)
    original_cave = binary.read_bytes(_CAVE, 4)
    writes: list[tuple[int, bytes, bytes, str]] = [
        (_CAVE, b"\xcc" * 4, original_cave, "cave"),
        (_ENTRY, b"\xeb\x00\x90\x90", b"\x00" * 4, "entry"),
    ]

    applied = CodeMobilityPass._write_mobility_transaction(binary, writes)

    expect(not applied, "transaction accepted a stale entry snapshot")
    expect(binary.read_bytes(_CAVE, 4) == original_cave, "preflight failure wrote the cave")
    expect(binary.read_bytes(_ENTRY, 4) == original_entry, "preflight failure changed the entry")


def test_architecture_transaction_rejects_overlapping_regions_before_writes() -> None:
    binary = InMemoryMobilityBinary(
        regions={_ENTRY: b"\xcc" * _ENTRY_SIZE},
        functions=_FUNCTIONS,
        blocks=_BLOCKS,
        disasm=_DISASM,
        sections=_SECTIONS,
    )
    original = binary.read_bytes(_ENTRY, 8)
    writes: list[tuple[int, bytes, bytes, str]] = [
        (_ENTRY, b"\x11" * 4, original[:4], "first"),
        (_ENTRY + 2, b"\x22" * 4, original[2:], "overlap"),
    ]

    applied = CodeMobilityPass._write_mobility_transaction(binary, writes)

    expect(not applied, "transaction accepted overlapping relocation regions")
    expect(binary.read_bytes(_ENTRY, 8) == original, "overlap rejection changed bytes")


def test_partial_entry_write_restores_entry_and_cave() -> None:
    binary = _PartialWriteBinary(failed_address=_ENTRY)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])
    expect(binary.write_history[-2][0] == _ENTRY and binary.write_history[-1][0] == _CAVE)


def test_partial_write_returning_success_is_detected_by_readback() -> None:
    binary = _PartialWriteBinary(failed_address=_CAVE, failure_returns_success=True)
    original = _original_bytes(binary)

    result, mutation_pass = _apply(binary)

    expect(result["blocks_moved"] == 0)
    expect(_original_bytes(binary) == original)
    expect(mutation_pass.get_records() == [])


def test_failed_entry_restoration_raises_mutation_rollback_error() -> None:
    binary = _PartialWriteBinary(failed_address=_ENTRY, fail_restore_address=_ENTRY)

    with pytest.raises(MutationRollbackError, match="Code mobility rollback could not verify"):
        _apply(binary)

    expect(binary._partial_failure_written)
