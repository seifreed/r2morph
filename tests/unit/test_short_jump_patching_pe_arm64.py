"""Checks for safe, fixed-width PE ARM64 branch-patch encoding."""

from __future__ import annotations

from typing import Any

from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect


class _BranchBinary:
    def __init__(self, address: int, instruction: bytes, text_size: int = 0x100):
        self.address = address
        self.instruction = instruction
        self.text_size = text_size

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "PE32+", "machine": "ARM64", "bits": 64}

    def get_sections(self) -> list[dict[str, Any]]:
        return [{"name": ".text", "vaddr": self.address, "vsize": self.text_size}]

    def read_bytes(self, address: int, size: int) -> bytes:
        if address != self.address:
            return b""
        return self.instruction[:size]


def test_pe_arm64_encoder_inverts_cbz_and_uses_wide_b_without_relocations() -> None:
    address = 0x1000
    binary = _BranchBinary(address, bytes.fromhex("c00000b4"))

    patch = ShortJumpPatchingPass._assemble_pe_arm64_patch(
        binary, address, {"size": 4, "jump": 0x1018, "reloc": False}, "cbz"
    )

    expect(patch is not None and patch[0] == bytes.fromhex("400000b505000014"))


def test_pe_arm64_encoder_preserves_tbz_bit_selector_and_inverts_condition() -> None:
    address = 0x1000
    binary = _BranchBinary(address, bytes.fromhex("c0001836"))

    patch = ShortJumpPatchingPass._assemble_pe_arm64_patch(
        binary, address, {"size": 4, "jump": 0x1018, "reloc": False}, "tbz"
    )

    expect(patch is not None and patch[0] == bytes.fromhex("4000183705000014"))


def test_pe_arm64_encoder_rejects_relocations_and_targets_outside_text_or_wide_range() -> None:
    address = 0x1000
    binary = _BranchBinary(address, bytes.fromhex("c00000b4"), text_size=1 << 28)

    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            binary, address, {"size": 4, "jump": 0x1018, "reloc": True}, "cbz"
        )
        is None
    )
    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            binary, address, {"size": 4, "jump": 0x20000000, "reloc": False}, "cbz"
        )
        is None
    )
    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            _BranchBinary(address, bytes.fromhex("c00000b4")),
            address,
            {"size": 4, "jump": 0x2000, "reloc": False},
            "cbz",
        )
        is None
    )
    expect(
        ShortJumpPatchingPass._assemble_pe_arm64_patch(
            binary, address, {"size": 4, "jump": 0x1020, "reloc": False}, "cbz"
        )
        is None
    )
