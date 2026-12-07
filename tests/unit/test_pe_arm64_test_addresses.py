from __future__ import annotations

from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_rva, pe_arm64_va


def test_pe_arm64_test_address_helpers_normalize_rva_and_va() -> None:
    observed = (
        pe_arm64_va(0x1000),
        pe_arm64_va(0x140001000),
        pe_arm64_rva(0x1000),
        pe_arm64_rva(0x140001000),
        pe_arm64_address(0x1004, 0x1000),
        pe_arm64_address(0x1004, 0x140001000),
    )
    expect(observed == (0x140001000, 0x140001000, 0x1000, 0x1000, 0x1004, 0x140001004), observed)
