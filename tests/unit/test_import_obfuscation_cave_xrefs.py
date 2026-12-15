"""Fail-closed xref checks for import-obfuscation code caves."""

from __future__ import annotations

from typing import Any

from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect

_SECTION_ADDRESS = 0x1000
_CAVE_OFFSET = 5
_CAVE_SIZE = 8


class _MachoBinary:
    def __init__(self) -> None:
        displacement = _CAVE_SIZE
        self.memory = b"\xe9" + displacement.to_bytes(4, "little", signed=True) + b"\x90" * _CAVE_SIZE
        self.r2 = self

    def get_sections(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "1.__TEXT.__text",
                "vaddr": _SECTION_ADDRESS,
                "size": len(self.memory),
                "vsize": len(self.memory),
                "perm": "r-x",
            }
        ]

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = address - _SECTION_ADDRESS
        return self.memory[offset : offset + size]

    def cmdj(self, command: str) -> list[dict[str, Any]] | None:
        if command.startswith("axtj @ "):
            return None
        if command == f"pdj 1 @ 0x{_SECTION_ADDRESS:x}":
            return [{"reloc": False}]
        if command == f"pdj {_CAVE_SIZE} @ 0x{_SECTION_ADDRESS + _CAVE_OFFSET:x}":
            return [{"reloc": False, "type": "nop"} for _ in range(_CAVE_SIZE)]
        return []


def test_x86_macho_cave_is_rejected_when_xrefs_are_unavailable() -> None:
    binary = _MachoBinary()

    caves = ImportTableObfuscationPass()._find_x86_macho_caves(binary)

    expect(not caves, "unknown xref data must not be interpreted as an unreferenced cave")


def test_xref_probe_distinguishes_no_references_from_unavailable_metadata() -> None:
    class _References:
        def __init__(self, value: list[dict[str, Any]] | None) -> None:
            self.value = value

        def cmdj(self, _command: str) -> list[dict[str, Any]] | None:
            return self.value

    no_references = type("Binary", (), {"r2": _References([])})()
    unavailable = type("Binary", (), {"r2": _References(None)})()

    expect(ImportTableObfuscationPass._has_incoming_reference(no_references, _SECTION_ADDRESS) is False)
    expect(ImportTableObfuscationPass._has_incoming_reference(unavailable, _SECTION_ADDRESS) is None)


def test_executable_macho_text_sections_skip_null_sizes() -> None:
    class _NullSizeBinary(_MachoBinary):
        def get_sections(self) -> list[dict[str, Any]]:
            section = super().get_sections()[0]
            section["size"] = None
            return [section]

    sections = ImportTableObfuscationPass._executable_macho_text_sections(_NullSizeBinary())

    expect(not sections, "null section sizes must not reach section reads")


def test_x86_relative_branch_target_accepts_bytearray_input() -> None:
    address = 0x1000
    instruction = bytearray(b"\xe9" + (8).to_bytes(4, "little", signed=True))

    target = ImportTableObfuscationPass._x86_relative_branch_target(address, instruction)

    expect(target == address + 5 + 8, target)
