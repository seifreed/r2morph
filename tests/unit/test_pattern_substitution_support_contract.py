"""Exact format/architecture support contract for pattern substitution."""

from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect


def test_pattern_substitution_support_matches_evidenced_cells() -> None:
    support = PatternSubstitutionPass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(support.supports("ELF", "arm64"))
    expect(not support.supports("PE", "arm64"))
    expect(not support.supports("Mach-O", "arm64"))
    expect(not support.supports("PE", "AArch64"))
