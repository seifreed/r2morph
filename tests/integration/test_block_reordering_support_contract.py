"""Regression coverage for the verified target boundary of block reordering."""

from r2morph.mutations.block_reordering import BlockReorderingPass
from tests.utils.assertions import expect


def test_block_reordering_keeps_non_elf_targets_as_previews() -> None:
    support = BlockReorderingPass().get_support()

    expect(
        support.formats == ("ELF", "Mach-O", "PE")
        and support.architectures == ("x86_64", "x86", "arm64", "arm")
        and support.stability == "stable"
        and support.notes
        == (
            "ELF x86-32 is bounded to the native-tested i386 fixture profile.",
            "ELF AArch64 is bounded stable for relocation-free leaf functions in static ET_EXEC images.",
            "ELF ARM32/A32 is limited to static ET_EXEC files with relocation-free, aligned leaf functions.",
            "Mach-O x86_64 remains preview pending broader native corpus evidence.",
            "Mach-O i386 evidence is limited to object-level emulation.",
            "PE x86_64 remains preview pending broader native corpus evidence.",
            "PE x86-32 remains preview pending broader native corpus evidence.",
            "PE ARM64 is limited to closed leaf functions with direct in-range branches and no unwind metadata.",
            "PE ARMNT Thumb is limited to direct-branch CFGs with register-only 16-bit instructions "
            "and no unwind metadata.",
            "Mach-O ARM64 is experimental: contiguous relocation-free leaf functions "
            "with internal direct branches only.",
            "Mach-O ARM32/A32 evidence is limited to relocation-free MH_OBJECT leaf functions "
            "with internal direct branches and register-only instructions.",
        )
    )
