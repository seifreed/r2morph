from __future__ import annotations

from types import SimpleNamespace

import pytest

from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect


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
