"""Regression coverage for the verified target boundary of block reordering."""

from r2morph.mutations.block_reordering import BlockReorderingPass
from tests.utils.assertions import expect


def test_block_reordering_keeps_non_elf_targets_as_previews() -> None:
    support = BlockReorderingPass().get_support()

    expect(
        support.formats == ("ELF", "Mach-O", "PE")
        and support.architectures == ("x86_64", "x86", "arm64")
        and support.stability == "stable"
        and support.notes
        == (
            "ELF x86-32 remains preview pending broader native corpus evidence.",
            "Mach-O x86_64 remains preview pending broader native corpus evidence.",
            "Mach-O i386 evidence is limited to object-level emulation.",
            "PE x86_64 remains preview pending broader native corpus evidence.",
            "PE x86-32 remains preview pending broader native corpus evidence.",
            "PE ARM64 is limited to closed leaf functions with direct in-range branches and no unwind metadata.",
        )
    )
