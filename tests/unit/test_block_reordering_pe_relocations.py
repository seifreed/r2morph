from r2morph.mutations.block_reordering import _contains_pe_base_relocation
from tests.utils.assertions import expect


def test_block_reordering_skips_functions_with_pe_base_relocations() -> None:
    expect(_contains_pe_base_relocation(0x1000, 0x20, {0x101F}))
    expect(not _contains_pe_base_relocation(0x1000, 0x20, {0x1020}))
    expect(not _contains_pe_base_relocation(0x1000, 0x20, {0x0FFF}))
