"""PE x86 call patches must not retain HIGHLOW fixups on rel32 operands."""

import struct

from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect

_IMAGE_BASE = 0x400000
_CALL_RVA = 0x1000
_CAVE_RVA = 0x1100
_RELOCATION_RVA = 0x3000
_RELOCATION_DIRECTORY_SIZE = 12
_IMAGE_REL_BASED_HIGHLOW = 3
_EXPECTED_ROLLBACK_WRITES = 2


class _MemoryBinary:
    def __init__(self) -> None:
        self.memory = bytearray(0x4000)
        call_site_offset = _CALL_RVA
        self.memory[call_site_offset : call_site_offset + 6] = b"\xff\x15" + (0x402000).to_bytes(4, "little")
        self.memory[_RELOCATION_RVA : _RELOCATION_RVA + _RELOCATION_DIRECTORY_SIZE] = struct.pack(
            "<IIHH", _CALL_RVA, _RELOCATION_DIRECTORY_SIZE, 0x3002, 0
        )

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = address - _IMAGE_BASE
        return bytes(self.memory[offset : offset + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        offset = address - _IMAGE_BASE
        self.memory[offset : offset + len(data)] = data
        return True


def test_patches_call_and_neutralizes_matching_relocation_with_rollback_journal() -> None:
    binary = _MemoryBinary()
    original_call = binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6)
    original_relocation = binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA + 8, 2)
    journal: list[tuple[int, bytes]] = []

    patched, diagnostics = APIHashingPass._patch_call_sites(
        binary,
        [{"from": _IMAGE_BASE + _CALL_RVA}],
        _IMAGE_BASE + _CAVE_RVA,
        journal,
        pe_relocations=(_IMAGE_BASE, _RELOCATION_RVA, _RELOCATION_DIRECTORY_SIZE),
    )

    expect(diagnostics.get("write_failed") is None)
    expect(binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 2) == b"\x2e\xe8")
    expect(binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA + 8, 2) == b"\x02\x00")
    expect(patched[0]["relocation_original_bytes"] == original_relocation.hex())
    expect(patched[0]["relocation_patched_bytes"] == "0200")

    expect(APIHashingPass._restore_hashed_import_writes(binary, journal))
    expect(binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6) == original_call)
    expect(binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA + 8, 2) == original_relocation)


def test_rebased_relative_call_still_targets_rebased_cave() -> None:
    binary = _MemoryBinary()
    journal: list[tuple[int, bytes]] = []

    patched, diagnostics = APIHashingPass._patch_call_sites(
        binary,
        [{"from": _IMAGE_BASE + _CALL_RVA}],
        _IMAGE_BASE + _CAVE_RVA,
        journal,
        pe_relocations=(_IMAGE_BASE, _RELOCATION_RVA, _RELOCATION_DIRECTORY_SIZE),
    )

    expect(diagnostics.get("write_failed") is None)
    expect(len(patched) == 1)

    # Model the PE loader applying a non-zero ASLR delta to every HIGHLOW
    # relocation that remains active in the table.
    delta = 0x660000
    relocated_base = _IMAGE_BASE + delta
    relocation_data = binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA, _RELOCATION_DIRECTORY_SIZE)
    page_rva, block_size = struct.unpack_from("<II", relocation_data)
    expect(block_size == _RELOCATION_DIRECTORY_SIZE)
    for offset in range(8, block_size, 2):
        entry = struct.unpack_from("<H", relocation_data, offset)[0]
        if entry >> 12 != _IMAGE_REL_BASED_HIGHLOW:
            continue
        target_rva = page_rva + (entry & 0x0FFF)
        target_address = _IMAGE_BASE + target_rva
        value = int.from_bytes(binary.read_bytes(target_address, 4), "little")
        expect(binary.write_bytes(target_address, (value + delta).to_bytes(4, "little")))

    call = binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6)
    expect(call.startswith(b"\x2e\xe8"))
    displacement = int.from_bytes(call[2:6], "little", signed=True)
    runtime_call_site = relocated_base + _CALL_RVA
    expect(runtime_call_site + 6 + displacement == relocated_base + _CAVE_RVA)


def test_partial_call_write_rolls_back_relocation_entry_and_call_bytes() -> None:
    class _PartialCallWriteBinary(_MemoryBinary):
        failed_call_write = False

        def write_bytes(self, address: int, data: bytes) -> bool:
            if address == _IMAGE_BASE + _CALL_RVA and not self.failed_call_write:
                self.failed_call_write = True
                super().write_bytes(address, data[:3])
                return False
            return super().write_bytes(address, data)

    binary = _PartialCallWriteBinary()
    original_call = binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6)
    original_relocation = binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA + 8, 2)
    journal: list[tuple[int, bytes]] = []

    patched, diagnostics = APIHashingPass._patch_call_sites(
        binary,
        [{"from": _IMAGE_BASE + _CALL_RVA}],
        _IMAGE_BASE + _CAVE_RVA,
        journal,
        pe_relocations=(_IMAGE_BASE, _RELOCATION_RVA, _RELOCATION_DIRECTORY_SIZE),
    )

    expect(not patched)
    expect(diagnostics["write_failed"] == 1)
    expect(len(journal) == _EXPECTED_ROLLBACK_WRITES)
    expect(APIHashingPass._restore_hashed_import_writes(binary, journal))
    expect(binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6) == original_call)
    expect(binary.read_bytes(_IMAGE_BASE + _RELOCATION_RVA + 8, 2) == original_relocation)


def test_invalid_relocation_table_rejects_call_patch_without_partial_writes() -> None:
    binary = _MemoryBinary()
    binary.write_bytes(_IMAGE_BASE + _RELOCATION_RVA, b"\x01" + b"\0" * 11)
    original_call = binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6)
    journal: list[tuple[int, bytes]] = []

    patched, diagnostics = APIHashingPass._patch_call_sites(
        binary,
        [{"from": _IMAGE_BASE + _CALL_RVA}],
        _IMAGE_BASE + _CAVE_RVA,
        journal,
        pe_relocations=(_IMAGE_BASE, _RELOCATION_RVA, _RELOCATION_DIRECTORY_SIZE),
    )

    expect(not patched)
    expect(diagnostics["write_failed"] == 1)
    expect(binary.read_bytes(_IMAGE_BASE + _CALL_RVA, 6) == original_call)
