"""Failure-injection tests for transactional x86-64 API hashing writes."""

from __future__ import annotations

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationRollbackError
from tests._doubles.in_memory_api_hashing_binary import InMemoryAPIHashingBinary
from tests.utils.assertions import expect

_BASE = 0x1000
_CALL_SITE_1 = _BASE
_CALL_SITE_2 = _BASE + 0x10
_CAVE = _BASE + 0x40
_STUB_SIZE = 11
_PLT = 0x2000
_ROLLBACK_ATTEMPT = 2
_CONTENTS = bytearray(128)
_CONTENTS[0:5] = b"\xe8\x00\x00\x00\x00"
_CONTENTS[0x10:0x15] = b"\xe8\x00\x00\x00\x00"
_CONTENTS[5:0x10] = b"\xcc" * 11
_CONTENTS[0x15:0x40] = b"\xcc" * (0x40 - 0x15)
_CONTENTS[0x40:0x80] = b"\x90" * 0x40
_SECTION = {"name": ".text", "vaddr": _BASE, "vsize": len(_CONTENTS), "perm": "r-x"}
_IMPORTS = [{"name": "MyApi", "plt": _PLT, "type": "FUNC", "libname": "lib"}]
_XREFS = [{"from": _CALL_SITE_1}, {"from": _CALL_SITE_2}]


class _PartialWriteBinary(InMemoryAPIHashingBinary):
    def __init__(
        self,
        *,
        partial_address: int,
        fail_restore: bool = False,
        partial_reports_success: bool = False,
    ) -> None:
        super().__init__(
            base_addr=_BASE,
            contents=bytes(_CONTENTS),
            section=_SECTION,
            imports=_IMPORTS,
            xrefs=_XREFS,
        )
        self.partial_address = partial_address
        self.fail_restore = fail_restore
        self.partial_reports_success = partial_reports_success
        self.write_counts: dict[int, int] = {}

    def get_arch_info(self) -> dict[str, object]:
        return {"arch": "x86_64", "bits": 64}

    def write_bytes(self, addr: int, data: bytes) -> bool:
        attempt = self.write_counts.get(addr, 0) + 1
        self.write_counts[addr] = attempt
        if addr == self.partial_address and attempt == 1:
            super().write_bytes(addr, data[:3])
            return self.partial_reports_success
        if addr == self.partial_address and self.fail_restore and attempt == _ROLLBACK_ATTEMPT:
            super().write_bytes(addr, data[:1])
            return False
        return super().write_bytes(addr, data)


def _apply(binary: InMemoryAPIHashingBinary) -> dict[str, object]:
    return APIHashingPass({"api_list": ["MyApi"]}).apply(binary)


def test_partial_stub_write_is_restored_and_skipped() -> None:
    binary = _PartialWriteBinary(partial_address=_CAVE)

    result = _apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect(binary.read_bytes(_BASE, len(_CONTENTS)) == bytes(_CONTENTS))


def test_partial_stub_write_reported_as_success_is_detected_and_restored() -> None:
    binary = _PartialWriteBinary(partial_address=_CAVE, partial_reports_success=True)

    result = _apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect(binary.read_bytes(_BASE, len(_CONTENTS)) == bytes(_CONTENTS))


def test_later_partial_call_site_write_restores_all_prior_writes() -> None:
    binary = _PartialWriteBinary(partial_address=_CALL_SITE_2)

    result = _apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect(binary.read_bytes(_BASE, len(_CONTENTS)) == bytes(_CONTENTS))


def test_unverifiable_call_site_rollback_raises_fatal_error() -> None:
    binary = _PartialWriteBinary(partial_address=_CALL_SITE_2, fail_restore=True)

    with pytest.raises(MutationRollbackError, match="binary must not be saved"):
        _apply(binary)

    expect(binary.read_bytes(_CAVE, _STUB_SIZE) == bytes(_CONTENTS[0x40 : 0x40 + _STUB_SIZE]))
    expect(binary.read_bytes(_CALL_SITE_1, 5) == bytes(_CONTENTS[:5]))
