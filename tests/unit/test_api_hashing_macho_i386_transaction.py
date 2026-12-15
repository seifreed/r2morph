"""Transactional API hashing coverage for the Mach-O i386 apply path."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations import api_hashing
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationRollbackError
from r2morph.relocations.cave_finder import CodeCave
from tests._doubles.in_memory_api_hashing_binary import InMemoryAPIHashingBinary
from tests.utils.assertions import expect

_BASE = 0x1000
_IMAGE_SIZE = 0x2000
_CALL_SITES = (_BASE + 0x10, _BASE + 0x20)
_IMPORT_TARGET = _BASE + 0x300
_CAVE = _BASE + 0x800
_PARTIAL_FALSE = "partial-false"
_PARTIAL_TRUE = "partial-true"
_PARTIAL_RAISES = "partial-raises"
_OUTCOME_RAISE = "raise"
_ROLLBACK_ATTEMPT = 2
_INJECTED_WRITE_EXCEPTION = "injected write exception after partial bytes"
_INJECTED_VALIDATION_EXCEPTION = "injected validation exception"
_IMPORT = {"name": "puts", "address": _IMPORT_TARGET}
_SECTION = {"name": "__TEXT,__text", "vaddr": _BASE, "vsize": _IMAGE_SIZE, "perm": "r-x"}


class _MachoI386Binary(InMemoryAPIHashingBinary):
    def __init__(self) -> None:
        contents = bytearray(b"\x90" * _IMAGE_SIZE)
        for call_site in _CALL_SITES:
            offset = call_site - _BASE
            displacement = _IMPORT_TARGET - (call_site + 5)
            contents[offset : offset + 5] = b"\xe8" + displacement.to_bytes(4, "little", signed=True)
        super().__init__(
            base_addr=_BASE,
            contents=bytes(contents),
            section=_SECTION,
            imports=[_IMPORT],
            xrefs=[{"from": address} for address in _CALL_SITES],
        )
        self.path = None
        self.original = bytes(contents)
        self.fault_address: int | None = None
        self.fault_mode = _PARTIAL_FALSE
        self.fail_restore = False
        self.write_counts: dict[int, int] = {}
        original_cmdj = self.r2.cmdj

        def cmdj(command: str) -> Any:
            if command.startswith("ij"):
                return {"bin": {"bintype": "mach0", "bits": 32, "arch": "x86", "machine": "386"}}
            return original_cmdj(command)

        self.r2.cmdj = cmdj  # type: ignore[method-assign]

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "MACH0", "arch": "x86", "bits": 32, "machine": "386"}

    def write_bytes(self, addr: int, data: bytes) -> bool:
        attempt = self.write_counts.get(addr, 0) + 1
        self.write_counts[addr] = attempt
        if addr == self.fault_address and attempt == 1:
            if self.fail_restore:
                super().write_bytes(addr, data)
                return False
            super().write_bytes(addr, data[:1])
            if self.fault_mode == _PARTIAL_RAISES:
                raise OSError(_INJECTED_WRITE_EXCEPTION)
            return self.fault_mode == _PARTIAL_TRUE
        if addr == self.fault_address and self.fail_restore and attempt == _ROLLBACK_ATTEMPT:
            return False
        return super().write_bytes(addr, data)


def _configured_pass(binary: _MachoI386Binary, monkeypatch: pytest.MonkeyPatch) -> APIHashingPass:
    mutation = APIHashingPass({"api_list": ["puts"], "arch": "x86"})
    monkeypatch.setattr(mutation, "_find_imports", lambda _binary: [_IMPORT])
    monkeypatch.setattr(api_hashing, "read_pe_header", lambda _path: None)
    monkeypatch.setattr(
        mutation,
        "_find_import_xrefs",
        lambda _binary, _imported: ([{"from": address} for address in _CALL_SITES], {"xref_lookup": "ok"}),
    )
    monkeypatch.setattr(
        api_hashing,
        "CaveFinder",
        lambda _binary: SimpleNamespace(
            find_caves=lambda: [CodeCave(address=_CAVE, size=32, section="__text", is_executable=True)]
        ),
    )
    return mutation


@pytest.mark.parametrize("fault_mode", (_PARTIAL_FALSE, _PARTIAL_TRUE, _PARTIAL_RAISES))
def test_macho_i386_apply_restores_cave_and_prior_call_after_partial_call_write(
    fault_mode: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _MachoI386Binary()
    mutation = _configured_pass(binary, monkeypatch)
    binary.fault_address = _CALL_SITES[1]
    binary.fault_mode = fault_mode

    result = mutation.apply(binary)

    expect(result["imports_hashed"] == 0, f"unexpected successful mutation: {result!r}")
    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


def test_macho_i386_apply_is_noop_when_no_import_call_xrefs_exist(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MachoI386Binary()
    mutation = _configured_pass(binary, monkeypatch)
    monkeypatch.setattr(mutation, "_find_import_xrefs", lambda _binary, _imported: ([], {"xref_lookup": "ok"}))

    result = mutation.apply(binary)

    expect(result["imports_hashed"] == 0)
    expect(result["imports_skipped"] == 1)
    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


@pytest.mark.parametrize("outcome", ("reject", _OUTCOME_RAISE))
def test_macho_i386_apply_rolls_back_when_validation_rejects_or_raises(
    outcome: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _MachoI386Binary()
    mutation = _configured_pass(binary, monkeypatch)

    class Validation:
        @staticmethod
        def validate_mutation(_binary: Any, _record: dict[str, Any]) -> SimpleNamespace:
            if outcome == _OUTCOME_RAISE:
                raise OSError(_INJECTED_VALIDATION_EXCEPTION)
            return SimpleNamespace(passed=False)

    mutation.bind_runtime(validation_manager=Validation())
    if outcome == _OUTCOME_RAISE:
        with pytest.raises(OSError, match=_INJECTED_VALIDATION_EXCEPTION):
            mutation.apply(binary)
    else:
        result = mutation.apply(binary)
        expect(result["imports_hashed"] == 0)

    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


def test_macho_i386_apply_aborts_when_partial_write_rollback_cannot_be_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _MachoI386Binary()
    mutation = _configured_pass(binary, monkeypatch)
    binary.fault_address = _CALL_SITES[1]
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError, match="binary must not be saved"):
        mutation.apply(binary)

    expect(mutation.get_records() == [])
