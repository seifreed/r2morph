"""Checks bounded Mach-O ARM64 branch-patch encoding."""

from __future__ import annotations

from typing import Any

from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect


class _MachoArm64BranchBinary:
    def __init__(self, address: int, instruction: bytes, text_size: int = 0x100):
        self.address = address
        self.instruction = instruction
        self.text_size = text_size

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "MACH064", "arch": "arm", "bits": 64}

    def get_sections(self) -> list[dict[str, Any]]:
        return [{"name": "0..__text", "vaddr": self.address, "size": self.text_size}]

    def read_bytes(self, address: int, size: int) -> bytes:
        if address < self.address or address + size > self.address + len(self.instruction):
            return b""
        offset = address - self.address
        return self.instruction[offset : offset + size]


def test_macho_arm64_encoder_inverts_cbz_and_uses_wide_b() -> None:
    address = 0x1000
    binary = _MachoArm64BranchBinary(address, bytes.fromhex("c00000b4"))

    patch = ShortJumpPatchingPass._assemble_pe_arm64_patch(
        binary, address, {"size": 4, "jump": 0x1018, "reloc": False}, "cbz"
    )

    expect(patch is not None and patch[0] == bytes.fromhex("400000b505000014"))


def test_macho_arm64_encoder_rejects_unknown_relocations_and_ambiguous_ranges() -> None:
    address = 0x1000
    binary = _MachoArm64BranchBinary(address, bytes.fromhex("c00000b4"))

    for instruction in (
        {"size": 4, "jump": 0x1018, "reloc": True},
        {"size": 4, "jump": 0x1018},
        {"size": 4, "jump": 0x1019, "reloc": False},
        {"size": 4, "jump": 0x1020, "reloc": False},
    ):
        expect(ShortJumpPatchingPass._assemble_pe_arm64_patch(binary, address, instruction, "cbz") is None)

    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            _MachoArm64BranchBinary(address, bytes.fromhex("c00000b4"), text_size=1 << 32),
            address,
            {"size": 4, "jump": 0x10000000, "reloc": False},
            "cbz",
        )
        is None
    )

    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            binary, address, {"size": 4, "jump": 0x1018, "reloc": False}, "cbnz"
        )
        is None
    )
    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            _MachoArm64BranchBinary(address, bytes.fromhex("c0001836")),
            address,
            {"size": 4, "jump": 0x1018, "reloc": False},
            "tbnz",
        )
        is None
    )

    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            _MachoArm64BranchBinary(address + 2, bytes.fromhex("c00000b4")),
            address + 2,
            {"size": 4, "jump": 0x1018, "reloc": False},
            "cbz",
        )
        is None
    )
