"""Failure-injection coverage for ARM32 API hash dispatch transactions."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationRollbackError
from tests._doubles.in_memory_api_hashing_binary import InMemoryAPIHashingBinary
from tests.utils.assertions import expect

_BASE = 0x1000
_CALL_SITES = (_BASE + 0x10, _BASE + 0x20)
_CAVE = _BASE + 0x1800
_IMAGE_SIZE = 0x2000
_PARTIAL_SIZE = 1
_ROLLBACK_ATTEMPT = 2
_NAMES = ("puts", "printf")
_CALL_BY_NAME = dict(zip(_NAMES, _CALL_SITES, strict=True))
_IMPORTS = [
    {"name": name, "address": call_site + 8, "ordinal": index}
    for index, (name, call_site) in enumerate(zip(_NAMES, _CALL_SITES, strict=True))
]
_SECTION = {"name": ".text", "vaddr": _BASE, "vsize": _IMAGE_SIZE, "perm": "r-x"}


class _DispatchBinary(InMemoryAPIHashingBinary):
    def __init__(self) -> None:
        content = bytearray(b"\x90" * _IMAGE_SIZE)
        for call_site in _CALL_SITES:
            offset = call_site - _BASE
            content[offset : offset + 4] = b"\x00\x00\x00\xeb"  # BL to call_site + 8.
        super().__init__(
            base_addr=_BASE,
            contents=bytes(content),
            section=_SECTION,
            imports=_IMPORTS,
            xrefs=[],
        )
        self.original = bytes(content)
        self.fault_address: int | None = None
        self.fault_mode = "partial-false"
        self.fail_restore = False
        self.write_counts: dict[int, int] = {}

        original_cmdj = self.r2.cmdj

        def cmdj(command: str) -> list[dict[str, Any]]:
            if command.startswith("pdj"):
                return [{"reloc": False}]
            return original_cmdj(command)

        self.r2.cmdj = cmdj  # type: ignore[method-assign]

    def write_bytes(self, addr: int, data: bytes) -> bool:
        attempt = self.write_counts.get(addr, 0) + 1
        self.write_counts[addr] = attempt
        if addr == self.fault_address and attempt == 1:
            super().write_bytes(addr, data[:_PARTIAL_SIZE])
            if self.fault_mode == "partial-raises":
                raise OSError("injected write exception after partial bytes")
            return self.fault_mode == "partial-true"
        if addr == self.fault_address and self.fail_restore and attempt == _ROLLBACK_ATTEMPT:
            return False
        return super().write_bytes(addr, data)


def _configured_pass(target: str, binary: _DispatchBinary, monkeypatch: pytest.MonkeyPatch) -> APIHashingPass:
    mutation = APIHashingPass({"api_list": list(_NAMES)})

    def find_xrefs(_binary: Any, imported: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str]]:
        return [{"from": _CALL_BY_NAME[str(imported["name"])], "perm": "r-x"}], {}

    monkeypatch.setattr(mutation, "_find_import_xrefs", find_xrefs)
    monkeypatch.setattr(mutation, "_find_elf_arm32_caves", lambda _binary, _size: [SimpleNamespace(address=_CAVE)])
    monkeypatch.setattr(mutation, "_find_arm32_caves", lambda _binary, _size: [SimpleNamespace(address=_CAVE)])
    monkeypatch.setattr(mutation, "_elf_arm32_address_bias", lambda _binary: 0)
    monkeypatch.setattr(mutation, "_macho_arm32_metadata", lambda _binary: {"fixture": True})
    monkeypatch.setattr(mutation, "_macho_arm32_import_stub", lambda _metadata, imported: imported["address"])
    monkeypatch.setattr(mutation, "_macho_arm32_branch_targets_import", lambda _metadata, _imported, _target: True)
    mutation._test_dispatch_target = target  # type: ignore[attr-defined]
    return mutation


def _apply_dispatch(mutation: APIHashingPass, binary: _DispatchBinary) -> dict[str, Any]:
    if mutation._test_dispatch_target == "elf":  # type: ignore[attr-defined]
        return mutation._apply_elf_arm32_hashed_imports(binary, _IMPORTS)
    return mutation._apply_macho_arm32_hashed_imports(binary, _IMPORTS)


@pytest.mark.parametrize("target", ("elf", "macho"))
@pytest.mark.parametrize("failure_site", ("cave", "first-call", "second-call"))
@pytest.mark.parametrize("fault_mode", ("partial-false", "partial-true", "partial-raises"))
def test_arm32_hash_dispatch_restores_every_attempted_write(
    target: str,
    failure_site: str,
    fault_mode: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _DispatchBinary()
    mutation = _configured_pass(target, binary, monkeypatch)
    binary.fault_address = {
        "cave": _CAVE,
        "first-call": _CALL_SITES[0],
        "second-call": _CALL_SITES[1],
    }[failure_site]
    binary.fault_mode = fault_mode

    if fault_mode == "partial-raises":
        with pytest.raises(OSError, match="injected write exception"):
            _apply_dispatch(mutation, binary)
    else:
        result = _apply_dispatch(mutation, binary)
        expect(result["imports_hashed"] == 0, f"{result=}, {binary.write_counts=}")

    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


@pytest.mark.parametrize("target", ("elf", "macho"))
def test_arm32_hash_dispatch_rejects_validation_without_checkpoint(
    target: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _DispatchBinary()
    mutation = _configured_pass(target, binary, monkeypatch)

    class RejectValidation:
        @staticmethod
        def validate_mutation(_binary: Any, _record: dict[str, Any]) -> SimpleNamespace:
            return SimpleNamespace(passed=False)

    mutation.bind_runtime(validation_manager=RejectValidation())
    result = _apply_dispatch(mutation, binary)

    expect(result["imports_hashed"] == 0)
    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


@pytest.mark.parametrize("target", ("elf", "macho"))
def test_arm32_hash_dispatch_restores_when_validation_raises_without_checkpoint(
    target: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _DispatchBinary()
    mutation = _configured_pass(target, binary, monkeypatch)

    class RaisingValidation:
        @staticmethod
        def validate_mutation(_binary: Any, _record: dict[str, Any]) -> None:
            raise OSError("injected validation exception")

    mutation.bind_runtime(validation_manager=RaisingValidation())
    with pytest.raises(OSError, match="injected validation exception"):
        _apply_dispatch(mutation, binary)

    expect(binary.read_bytes(_BASE, _IMAGE_SIZE) == binary.original)
    expect(mutation.get_records() == [])


@pytest.mark.parametrize("target", ("elf", "macho"))
def test_arm32_hash_dispatch_aborts_if_rollback_cannot_be_verified(
    target: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _DispatchBinary()
    mutation = _configured_pass(target, binary, monkeypatch)
    binary.fault_address = _CALL_SITES[1]
    binary.fail_restore = True

    with pytest.raises(MutationRollbackError, match="binary must not be saved"):
        _apply_dispatch(mutation, binary)

    expect(mutation.get_records() == [])


@pytest.mark.parametrize("target", ("elf", "macho"))
def test_arm32_hash_dispatch_records_only_verified_writes(
    target: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = _DispatchBinary()
    mutation = _configured_pass(target, binary, monkeypatch)
    result = _apply_dispatch(mutation, binary)

    expect(result["imports_hashed"] == len(_IMPORTS))
    expect(len(mutation.get_records()) == 1)
    expect(binary.read_bytes(_CAVE, _IMAGE_SIZE - (_CAVE - _BASE)) != binary.original[_CAVE - _BASE :])
