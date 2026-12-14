from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.string_obfuscation import (
    _STATIC_POINTER_SCAN_CHUNK_BYTES,
    StringObfuscationPass,
    _StaticPointerWorkBudget,
    _StringReferenceScan,
)
from tests.utils.assertions import expect

_TABLE_ADDRESS = 0x2000
_MINIMUM_CHUNK_READS = 2
_MAXIMUM_CHUNK_READS = 3


class _MemoryBinary:
    def __init__(self, data: bytes = b"private-marker") -> None:
        self.address = 0x1000
        self.memory = bytearray(data)
        self.write_count = 0
        self.fail_write: str | None = None
        self.fail_restore = False
        self.references: set[int] = set()

    def read_bytes(self, address: int, size: int) -> bytes:
        start = address - self.address
        return bytes(self.memory[start : start + size])

    def write_bytes(self, address: int, data: bytes) -> bool:
        self.write_count += 1
        start = address - self.address
        restoring = data == b"private-marker"
        if restoring and self.fail_restore:
            self.memory[start] = ord("X")
            return False
        if self.fail_write == "partial" and self.write_count == 1:
            count = max(1, len(data) // 2)
            self.memory[start : start + count] = data[:count]
            return False
        if self.fail_write == "mismatch" and self.write_count == 1:
            self.memory[start : start + len(data)] = data
            self.memory[start] ^= 0x01
            return True
        self.memory[start : start + len(data)] = data
        return True

    def get_xrefs_to(self, address: int) -> list[dict[str, int]]:
        return [{"from": 0x2000, "to": address}] if address in self.references else []


def test_string_write_partial_failure_restores_original_without_session() -> None:
    binary = _MemoryBinary()
    binary.fail_write = "partial"
    original = bytes(binary.memory)

    applied = StringObfuscationPass._write_bytes_transactionally(binary, binary.address, original, b"replacement!!!")

    expect(applied is False)
    expect(bytes(binary.memory) == original)


def test_zero_probability_never_mutates_when_random_draw_is_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    original = bytes(binary.memory)
    mutation_pass = StringObfuscationPass({"probability": 0.0, "encoding": "rot13"})
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)

    encoded = mutation_pass._obfuscate_string(
        binary,
        {"name": ".rodata"},
        {"addr": binary.address, "size": len(original)},
    )

    expect(encoded == 0, "zero probability accepted the exact-zero random draw")
    expect(binary.write_count == 0, "zero probability attempted a string write")
    expect(bytes(binary.memory) == original, "zero probability changed the string bytes")


def test_string_write_readback_mismatch_is_restored() -> None:
    binary = _MemoryBinary()
    binary.fail_write = "mismatch"
    original = bytes(binary.memory)

    applied = StringObfuscationPass._write_bytes_transactionally(binary, binary.address, original, b"replacement!!!")

    expect(applied is False)
    expect(bytes(binary.memory) == original)


def test_string_write_raises_when_rollback_cannot_be_verified() -> None:
    binary = _MemoryBinary()
    binary.fail_write = "partial"
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError, match="rollback could not verify"):
        StringObfuscationPass._write_bytes_transactionally(
            binary, binary.address, bytes(binary.memory), b"replacement!!!"
        )


@pytest.mark.parametrize("interior_offset", (1, 5, 12, 13))
def test_string_reference_to_any_interior_byte_is_rejected(interior_offset: int) -> None:
    binary = _MemoryBinary()
    binary.references.add(binary.address + interior_offset)

    expect(not StringObfuscationPass._is_unreferenced(binary, binary.address, len(binary.memory)))


def test_string_reference_scan_fails_closed_when_xref_lookup_is_unavailable() -> None:
    class NoXrefs:
        def get_xrefs_to(self, _address: int) -> list[dict[str, int]]:
            raise RuntimeError("xref scan unavailable")

    expect(not StringObfuscationPass._is_unreferenced(NoXrefs(), 0x1000, 4))


def test_elf_instruction_operand_reference_is_rejected_when_xrefs_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class XrefBlindElf(_MemoryBinary):
        def __init__(self) -> None:
            super().__init__(b"referenced-marker\x00")
            self.address = 0x1000

        @staticmethod
        def is_analyzed() -> bool:
            return True

        @staticmethod
        def get_arch_info() -> dict[str, object]:
            return {"format": "ELF", "arch": "x86", "bits": 64}

        def get_sections(self) -> list[dict[str, object]]:
            return [{"name": ".rodata", "paddr": 0, "vaddr": self.address, "size": len(self.memory)}]

        @staticmethod
        def get_functions() -> list[dict[str, int]]:
            return [{"addr": 0x2000}]

        def get_function_disasm(self, _address: int) -> list[dict[str, int]]:
            # Simulate incomplete radare2 xrefs while preserving the decoded
            # absolute operand that points at the string.
            return [{"ptr": self.address}]

    binary = XrefBlindElf()
    binary.references.clear()
    original = bytes(binary.memory)
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)
    mutation_pass = StringObfuscationPass({"probability": 1.0, "encoding": "rot13"})

    result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.memory) == original)


@pytest.mark.parametrize(
    ("pointer_form", "byteorder"),
    [("virtual_address", "little"), ("file_offset", "little"), ("virtual_address", "big")],
)
def test_static_data_pointer_reference_is_rejected_without_xrefs_or_instruction_operands(
    pointer_form: str,
    byteorder: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    string_address = 0x1000
    string_file_offset = 0x100
    string_bytes = b"referenced-marker\x00"
    target_offset = 3
    pointer_value = (
        string_address + target_offset if pointer_form == "virtual_address" else string_file_offset + target_offset
    )
    pointer_bytes = pointer_value.to_bytes(8, byteorder)

    class DataPointerElf:
        def __init__(self) -> None:
            self.string_memory = bytearray(string_bytes)
            self.table_memory = bytearray(pointer_bytes)
            self.write_count = 0

        @staticmethod
        def is_analyzed() -> bool:
            return True

        @staticmethod
        def get_arch_info() -> dict[str, object]:
            return {"format": "ELF", "arch": "x86", "bits": 64, "endian": byteorder}

        @staticmethod
        def get_functions() -> list[dict[str, int]]:
            return [{"addr": 0x3000}]

        @staticmethod
        def get_function_disasm(_address: int) -> list[dict[str, object]]:
            return [{"offset": 0x3000, "size": 1, "disasm": "nop"}]

        @staticmethod
        def get_sections() -> list[dict[str, object]]:
            return [
                {
                    "name": ".rodata",
                    "paddr": string_file_offset,
                    "vaddr": string_address,
                    "size": len(string_bytes),
                },
                {"name": ".data", "paddr": 0x200, "vaddr": 0x2000, "size": len(pointer_bytes)},
            ]

        def read_bytes(self, address: int, size: int) -> bytes:
            if string_address <= address < string_address + len(self.string_memory):
                offset = address - string_address
                return bytes(self.string_memory[offset : offset + size])
            if _TABLE_ADDRESS <= address < _TABLE_ADDRESS + len(self.table_memory):
                offset = address - _TABLE_ADDRESS
                return bytes(self.table_memory[offset : offset + size])
            return b""

        def write_bytes(self, address: int, data: bytes) -> bool:
            self.write_count += 1
            offset = address - string_address
            self.string_memory[offset : offset + len(data)] = data
            return True

        @staticmethod
        def get_xrefs_to(_address: int) -> list[dict[str, int]]:
            return []

    binary = DataPointerElf()
    original = bytes(binary.string_memory)
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)

    result = StringObfuscationPass({"probability": 1.0, "encoding": "rot13"}).apply(binary)

    expect(result["mutations_applied"] == 0)
    expect(binary.write_count == 0)
    expect(bytes(binary.string_memory) == original)


def test_static_pointer_scan_budget_fails_closed_before_loading_large_sections() -> None:
    section_size = 16 * 1024 * 1024
    budget = _StaticPointerWorkBudget(remaining_search_bytes=128 * 1024 * 1024)

    class LargeSectionMetadata:
        def __init__(self) -> None:
            self.section_reads = 0

        def get_xrefs_to(self, _address: int) -> list[dict[str, int]]:
            return []

        def read_bytes(self, _address: int, _size: int) -> bytes:
            self.section_reads += 1
            raise AssertionError("budget check should happen before any large section read")

    binary = LargeSectionMetadata()
    reference_scan = _StringReferenceScan(
        instruction_references=frozenset(),
        instruction_scan_required=True,
        static_reference_regions=[(0x100, 0x1000, section_size)],
        static_pointer_width=8,
        static_byteorder="little",
        static_pointer_budget=budget,
        address_base=0,
        static_scan_required=True,
    )

    is_unreferenced = StringObfuscationPass._is_unreferenced(
        binary,
        0x2000,
        64,
        reference_scan=reference_scan,
        static_reference_targets=(0x2000, 0x1000),
    )

    expect(not is_unreferenced, "budget exhaustion must reject a candidate instead of assuming it is unused")
    expect(binary.section_reads == 0, "budget should prevent loading a large section")
    expect(budget.remaining_search_bytes == 128 * 1024 * 1024, "denied scans must not consume work budget")


def test_pe_static_pointer_regions_exclude_base_relocation_metadata() -> None:
    sections = [
        {"name": ".rdata", "paddr": 0x200, "vaddr": 0x1400, "size": 0x80},
        {"name": ".data", "paddr": 0x280, "vaddr": 0x1480, "size": 0x80},
        {"name": ".RELOC", "paddr": 0x300, "vaddr": 0x1800, "size": 0x40},
        {"name": ".debug_frame", "paddr": 0x340, "vaddr": 0x1840, "size": 0x40},
        {"name": ".pdata", "paddr": 0x380, "vaddr": 0x1880, "size": 0x40},
    ]

    pe_regions = StringObfuscationPass._map_static_reference_regions(sections, binary_format="PE32")
    generic_regions = StringObfuscationPass._map_static_reference_regions(sections)

    expect(pe_regions == [(0x200, 0x1400, 0x80), (0x280, 0x1480, 0x80)])
    expect(
        generic_regions
        == [
            (0x200, 0x1400, 0x80),
            (0x280, 0x1480, 0x80),
            (0x300, 0x1800, 0x40),
            (0x340, 0x1840, 0x40),
            (0x380, 0x1880, 0x40),
        ]
    )


def test_static_pointer_scan_carries_pointer_bytes_across_bounded_chunks() -> None:
    base = 0x4000
    section_size = 2 * _STATIC_POINTER_SCAN_CHUNK_BYTES + 32
    target = 0x123456789ABCDEF0
    data = bytearray(section_size)
    pointer_offset = _STATIC_POINTER_SCAN_CHUNK_BYTES - 4
    data[pointer_offset : pointer_offset + 8] = target.to_bytes(8, "little")

    class ChunkedSection:
        def __init__(self) -> None:
            self.max_read_size = 0
            self.read_count = 0

        def read_bytes(self, address: int, size: int) -> bytes:
            self.max_read_size = max(self.max_read_size, size)
            self.read_count += 1
            offset = address - base
            return bytes(data[offset : offset + size])

    binary = ChunkedSection()
    reference_scan = _StringReferenceScan(
        instruction_references=frozenset(),
        instruction_scan_required=False,
        static_reference_regions=[(0, base, section_size)],
        static_pointer_width=8,
        static_byteorder="little",
        static_pointer_budget=_StaticPointerWorkBudget(remaining_search_bytes=128 * 1024 * 1024),
        address_base=0,
        static_scan_required=True,
    )

    result = StringObfuscationPass._has_static_pointer_reference(binary, reference_scan, (target,), 1)

    expect(result is True, "a pointer spanning two reads must still be detected")
    expect(binary.max_read_size == _STATIC_POINTER_SCAN_CHUNK_BYTES)
    expect(_MINIMUM_CHUNK_READS <= binary.read_count <= _MAXIMUM_CHUNK_READS)


def test_mutation_record_does_not_contain_original_string_content(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    pass_obj = StringObfuscationPass({"probability": 1.0, "encoding": "rot13"})
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)
    string_info = {
        "addr": binary.address,
        "size": len(binary.memory),
        "content": "private-marker",
    }

    encoded = pass_obj._obfuscate_string(binary, {"name": ".rodata"}, string_info)
    record = pass_obj.get_records()[0].to_dict()

    expect(encoded == len(binary.memory))
    expect("original_content_preview" not in record["metadata"])
    expect("private-marker" not in str(record))
    expect(record["original_bytes"] == "")
    expect(record["mutated_bytes"] == "")
    expect("key" not in record["metadata"])
    expect(record["metadata"]["content_redacted"] is True)


def test_failed_validation_restores_string_without_session() -> None:
    class RejectMutation:
        def capture_structural_baseline(self, _binary: _MemoryBinary, _function: object) -> dict[str, object]:
            return {}

        def validate_mutation(self, _binary: _MemoryBinary, _record: dict[str, object]) -> SimpleNamespace:
            return SimpleNamespace(passed=False)

    binary = _MemoryBinary()
    original = bytes(binary.memory)
    pass_obj = StringObfuscationPass({"probability": 1.0, "encoding": "rot13"})
    pass_obj.bind_runtime(validation_manager=RejectMutation())
    string_info = {"addr": binary.address, "size": len(binary.memory), "content": "private-marker"}

    encoded = pass_obj._obfuscate_string(binary, {"name": ".rodata"}, string_info)

    expect(encoded == 0)
    expect(bytes(binary.memory) == original)
    expect(pass_obj.get_records() == [])
