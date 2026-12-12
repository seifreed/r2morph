from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from r2morph.analysis.exception_models import ExceptionFrame
from r2morph.mutations.function_outlining import (
    FunctionOutliningPass,
    OutlinedChunk,
    _function_overlaps_unwind_frame,
)
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_CHUNK_ADDRESS = 0x1000
_LINEAR_PREFIX_SIZE = 5
_LINEAR_ADDR_STREAM_SIZE = 9
_RELOCATION_WRITE_COUNT = 2
_RIP_RELATIVE_LOAD_SIZE = 7


class _ChunkBinary:
    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _CHUNK_ADDRESS and size == _LINEAR_PREFIX_SIZE:
            return b"\x89\xd8\x83\xc0\x01"
        return b""


class _AddressChunkBinary:
    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _CHUNK_ADDRESS and size == _LINEAR_ADDR_STREAM_SIZE:
            return b"\x89\xd8\x83\xc0\x01\x83\xc0\x02"
        return b""


class _SevenByteChunkBinary:
    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _CHUNK_ADDRESS and size == _RIP_RELATIVE_LOAD_SIZE:
            return bytes.fromhex("488b0534120000")
        return b""


class _RelocationBinary:
    def __init__(self, *, interior_xref: bool | None) -> None:
        self.regions = {
            _CHUNK_ADDRESS: bytearray(b"\x89\xd8\x83\xc0\x01"),
            0x2000: bytearray(10),
        }
        self.interior_xref = interior_xref
        self.writes: list[tuple[int, bytes]] = []
        self.r2 = SimpleNamespace(cmdj=self.cmdj)

    def cmdj(self, command: str) -> list[dict[str, int]] | None:
        if not command.startswith("axtj @ "):
            return []
        target = int(command.rsplit("0x", 1)[1], 16)
        if self.interior_xref is None:
            return None
        if self.interior_xref and target == _CHUNK_ADDRESS + 1:
            return [{"from": _CHUNK_ADDRESS + 0x100}]
        return []

    def read_bytes(self, address: int, size: int) -> bytes:
        for region_address, region in self.regions.items():
            if region_address <= address and address + size <= region_address + len(region):
                offset = address - region_address
                return bytes(region[offset : offset + size])
        return b""

    def write_bytes(self, address: int, data: bytes) -> bool:
        for region_address, region in self.regions.items():
            if region_address <= address and address + len(data) <= region_address + len(region):
                offset = address - region_address
                region[offset : offset + len(data)] = data
                self.writes.append((address, data))
                return True
        return False


def _chunk_with_branch_terminator() -> OutlinedChunk:
    instructions: list[dict[str, Any]] = [
        {"offset": _CHUNK_ADDRESS, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"},
        {"offset": 0x1002, "size": 3, "bytes": "83c001", "disasm": "add eax, 1"},
        {"offset": 0x1005, "size": 2, "type": "cjmp", "disasm": "je 0x1010", "jump": 0x1010},
    ]
    return OutlinedChunk(1, _CHUNK_ADDRESS, instructions)


def test_chunk_bytes_relocates_linear_prefix_before_branch() -> None:
    data = FunctionOutliningPass._chunk_bytes(_ChunkBinary(), _chunk_with_branch_terminator())

    expect(data is not None and data[0] == _CHUNK_ADDRESS)


def test_chunk_bytes_excludes_branch_from_relocated_size() -> None:
    data = FunctionOutliningPass._chunk_bytes(_ChunkBinary(), _chunk_with_branch_terminator())

    expect(data is not None and data[1] == _LINEAR_PREFIX_SIZE)


def test_chunk_bytes_uses_addr_when_radare2_omits_offset() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {"addr": _CHUNK_ADDRESS, "size": 4, "bytes": "89d8", "disasm": "mov eax, ebx"},
            {"addr": 0x1004, "size": 5, "bytes": "83c002", "disasm": "add eax, 2"},
        ],
    )

    data = FunctionOutliningPass._chunk_bytes(_AddressChunkBinary(), chunk)

    expect(data is not None and data[1] == _LINEAR_ADDR_STREAM_SIZE)


def test_chunk_bytes_rejects_noncontiguous_instruction_stream() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {"offset": _CHUNK_ADDRESS, "size": 2, "disasm": "mov eax, ebx"},
            {"offset": 0x1003, "size": 3, "disasm": "add eax, 1"},
        ],
    )

    expect(FunctionOutliningPass._chunk_bytes(_ChunkBinary(), chunk) is None)


def test_chunk_bytes_rejects_pc_relative_memory_instruction() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {
                "offset": _CHUNK_ADDRESS,
                "size": 7,
                "bytes": "488d0534120000",
                "disasm": "lea rax, [0x223b]",
            }
        ],
    )

    expect(FunctionOutliningPass._chunk_bytes(_ChunkBinary(), chunk) is None)


def test_chunk_bytes_rejects_memory_instruction_without_decodable_bytes() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {
                "offset": _CHUNK_ADDRESS,
                "size": 7,
                "bytes": "not-hex",
                "disasm": "lea rax, [rcx + rdx]",
            }
        ],
    )

    expect(FunctionOutliningPass._chunk_bytes(_ChunkBinary(), chunk) is None)


def test_chunk_bytes_rejects_memory_instruction_when_raw_bytes_are_missing() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {
                "offset": _CHUNK_ADDRESS,
                "size": _RIP_RELATIVE_LOAD_SIZE,
                "disasm": "mov rax, qword [0x223b]",
            }
        ],
    )

    expect(FunctionOutliningPass._chunk_bytes(_SevenByteChunkBinary(), chunk) is None)


def test_relocate_chunk_rejects_internal_branch_target() -> None:
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [{"offset": _CHUNK_ADDRESS, "size": 5, "disasm": "mov eax, ebx"}],
        branch_targets=(_CHUNK_ADDRESS + 2,),
    )
    caves = [CodeCave(0x2000, 32, ".x", True)]

    relocated, _ = FunctionOutliningPass()._relocate_chunk(_ChunkBinary(), 0, chunk, caves, 0)

    expect(not relocated)


def test_relocate_chunk_rejects_incoming_reference_to_interior_byte() -> None:
    binary = _RelocationBinary(interior_xref=True)
    original = {address: bytes(data) for address, data in binary.regions.items()}
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {"offset": _CHUNK_ADDRESS, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"},
            {"offset": _CHUNK_ADDRESS + 2, "size": 3, "bytes": "83c001", "disasm": "add eax, 1"},
        ],
    )

    relocated, _ = FunctionOutliningPass()._relocate_chunk(binary, 0, chunk, [CodeCave(0x2000, 10, ".text", True)], 0)

    expect(not relocated and binary.writes == [])
    expect({address: bytes(data) for address, data in binary.regions.items()} == original)


def test_relocate_chunk_fails_closed_when_xref_metadata_is_unavailable() -> None:
    binary = _RelocationBinary(interior_xref=None)
    original = {address: bytes(data) for address, data in binary.regions.items()}
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {"offset": _CHUNK_ADDRESS, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"},
            {"offset": _CHUNK_ADDRESS + 2, "size": 3, "bytes": "83c001", "disasm": "add eax, 1"},
        ],
    )

    relocated, _ = FunctionOutliningPass()._relocate_chunk(binary, 0, chunk, [CodeCave(0x2000, 10, ".text", True)], 0)

    expect(not relocated and binary.writes == [])
    expect({address: bytes(data) for address, data in binary.regions.items()} == original)


def test_interior_reference_scan_rejects_chunks_over_64_bytes() -> None:
    binary = _RelocationBinary(interior_xref=False)

    expect(not FunctionOutliningPass._interior_references_absent(binary, _CHUNK_ADDRESS, 65))


def test_relocate_chunk_accepts_complete_unreferenced_xref_scan() -> None:
    binary = _RelocationBinary(interior_xref=False)
    chunk = OutlinedChunk(
        1,
        _CHUNK_ADDRESS,
        [
            {"offset": _CHUNK_ADDRESS, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"},
            {"offset": _CHUNK_ADDRESS + 2, "size": 3, "bytes": "83c001", "disasm": "add eax, 1"},
        ],
    )

    relocated, _ = FunctionOutliningPass()._relocate_chunk(binary, 0, chunk, [CodeCave(0x2000, 10, ".text", True)], 0)

    expect(
        relocated and len(binary.writes) == _RELOCATION_WRITE_COUNT,
        f"unreferenced chunk should relocate; writes={binary.writes!r} regions={binary.regions!r}",
    )


def test_function_outlining_rejects_function_covered_by_unwind_frame() -> None:
    function = {"addr": _CHUNK_ADDRESS, "size": 0x20}
    frames = {0x0FF0: ExceptionFrame(function_start=0x0FF0, function_end=0x1010)}

    expect(_function_overlaps_unwind_frame(function, frames))
