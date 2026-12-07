"""Exact format/architecture support contract for anti-disassembly."""

from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.utils.assertions import expect


def test_anti_disassembly_support_matches_matrix_cells() -> None:
    support = AntiDisassemblyPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("PE", "arm"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(not support.supports("PE", "AArch64"))
