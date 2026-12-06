"""Exact format/architecture support contract for opaque predicates."""

from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect


def test_opaque_predicates_support_matches_matrix_cells() -> None:
    support = OpaquePredicatePass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(not support.supports("Mach-O", "x86"))
