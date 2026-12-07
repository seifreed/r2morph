"""Exact format/architecture support contract for block reordering."""

from r2morph.mutations.block_reordering import BlockReorderingPass
from tests.utils.assertions import expect


def test_block_reordering_support_matches_matrix_cells() -> None:
    support = BlockReorderingPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("PE", "arm64"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(support.supports("Mach-O", "arm64"))
    expect(support.supports("Mach-O", "arm"))
