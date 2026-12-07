"""Exact format/architecture support contract for opaque predicates."""

from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect


def test_opaque_predicates_support_matches_matrix_cells() -> None:
    support = OpaquePredicatePass().get_support()

    expect(support.supports("ELF", "x86_64"))
    expect(support.supports("ELF", "x86"))
    expect(support.supports("PE", "x86_64"))
    expect(support.supports("PE", "x86"))
    expect(support.supports("PE", "arm64"))
    expect(support.supports("Mach-O", "x86_64"))
    expect(support.supports("Mach-O", "x86"))
    expect(support.supports("Mach-O", "arm64"))
    expect(support.supports("ELF", "arm64"))
    expect(support.supports("ELF", "arm"))


def test_arm64_branch_encoders_check_alignment_and_reach() -> None:
    expect(OpaquePredicatePass._arm64_branch(0x1010, 0x1000) == bytes.fromhex("04000014"))
    expect(OpaquePredicatePass._arm64_branch(0x1002, 0x1000) is None)
    expect(OpaquePredicatePass._arm64_branch(0x1000 + (1 << 27), 0x1000) is None)
    expect(OpaquePredicatePass._arm64_compare_branch_zero(0x1010, 0x1000, nonzero=False) == bytes.fromhex("9f0000b4"))
    expect(OpaquePredicatePass._arm64_compare_branch_zero(0x1010, 0x1000, nonzero=True) == bytes.fromhex("9f0000b5"))
    expect(OpaquePredicatePass._arm64_compare_branch_zero(0x1000 + (1 << 20), 0x1000, nonzero=False) is None)
