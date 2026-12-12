"""Mutation-path tests for the PE ARMNT dynamic API resolver."""

from __future__ import annotations

from typing import Any

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.api_hashing_armnt_resolver import assemble_pe_armnt_resolver
from r2morph.relocations.cave_finder import CodeCave
from tests.utils.assertions import expect

_CAVE = 0x200000
_CALL_SITE = 0x210000
_IMPORT_THUNK = 0x600000
_CAVE_SIZE = 512
_ORIGINAL_STUB_SIZE = 12
_MIN_BRANCH = 0xE000
_THUMB_NOP = b"\x00\xbf"
_THUMB_RETURN = b"\x70\x47"


class _MemoryBinary:
    def __init__(self, fail_once_at: int | None = None) -> None:
        self.path = "armnt-fixture.exe"
        self.fail_once_at = fail_once_at
        self.failure_injected = False
        self._segments = {
            _CAVE: bytearray(b"\x00\xbf" * (_CAVE_SIZE // 2)),
            _CALL_SITE: bytearray(APIHashingPass._encode_thumb_branch(_CALL_SITE, _IMPORT_THUNK, link=True) or b""),
        }
        self.writes: list[tuple[int, bytes]] = []

    def read_bytes(self, address: int, size: int) -> bytes:
        for start, content in self._segments.items():
            offset = address - start
            if offset >= 0 and offset + size <= len(content):
                return bytes(content[offset : offset + size])
        return b""

    def write_bytes(self, address: int, content: bytes) -> bool:
        for start, segment in self._segments.items():
            offset = address - start
            if offset >= 0 and offset + len(content) <= len(segment):
                if address == self.fail_once_at and not self.failure_injected:
                    self.failure_injected = True
                    segment[offset : offset + min(2, len(content))] = content[:2]
                    return False
                segment[offset : offset + len(content)] = content
                self.writes.append((address, bytes(content)))
                return True
        return False


class _CaveBinary:
    def __init__(self, address: int, cave_size: int) -> None:
        branch_disp = cave_size - 2
        branch = (_MIN_BRANCH | ((branch_disp >> 1) & 0x07FF)).to_bytes(2, "little")
        self.address = address
        self.data = branch + _THUMB_NOP * (cave_size // 2) + _THUMB_RETURN
        self.r2 = self

    def get_sections(self) -> list[dict[str, Any]]:
        return [
            {
                "name": ".text",
                "vaddr": self.address,
                "size": len(self.data),
                "vsize": len(self.data),
                "perm": "r-x",
            }
        ]

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = address - self.address
        return self.data[offset : offset + size] if offset >= 0 else b""

    def cmdj(self, _command: str) -> list[Any]:
        return []


def _import(**overrides: Any) -> dict[str, Any]:
    return {
        "name": "CreateFileA",
        "address": _IMPORT_THUNK,
        "dll": "kernel32.dll",
        "pe_fallback_verified": True,
        **overrides,
    }


def test_armnt_mutation_installs_full_resolver_and_patches_only_verified_call(monkeypatch: pytest.MonkeyPatch) -> None:
    binary = _MemoryBinary()
    mutation = APIHashingPass({"api_list": ["CreateFileA"], "hash_algorithm": "ror13"})
    monkeypatch.setattr(mutation, "_find_import_xrefs", lambda _binary, _imported: ([{"from": _CALL_SITE}], {}))
    caves = [CodeCave(_CAVE, _CAVE_SIZE, ".text", True)]

    applied, next_cave = mutation._apply_armnt_hashed_import(
        binary, _import(), mutation._hash_api("CreateFileA"), caves, 0
    )

    expected = assemble_pe_armnt_resolver(
        mutation._hash_api("CreateFileA"), "ror13", "kernel32.dll", _IMPORT_THUNK, _CAVE
    )
    expect(applied)
    expect(next_cave == 0)
    expect(binary.read_bytes(_CAVE, len(expected)) == expected)
    expect(len(expected) > _ORIGINAL_STUB_SIZE)
    expect(binary.read_bytes(_CALL_SITE, 4) == APIHashingPass._encode_thumb_branch(_CALL_SITE, _CAVE, link=True))
    expect(len(mutation._records) == 1)
    expect(mutation._records[0].end_address == _CAVE + len(expected))


@pytest.mark.parametrize("cave_size, expected_count", [(384, 1), (514, 0)])
def test_armnt_cave_search_accepts_dynamic_resolver_length_only_within_bound(
    cave_size: int, expected_count: int
) -> None:
    binary = _CaveBinary(_CAVE, cave_size)

    caves = APIHashingPass._find_armnt_caves(binary)

    expect(len(caves) == expected_count)
    if caves:
        expect(caves[0].address == _CAVE + 2)
        expect(caves[0].size == cave_size)


def test_armnt_import_discovery_marks_only_verified_thunks_for_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    iat = 0x5000
    thunk = 0x402000

    class _ImportR2:
        def cmdj(self, command: str) -> list[dict[str, Any]] | dict[str, Any]:
            if command == "ij":
                return {"bin": {"bintype": "pe"}}
            if command == "iij":
                return [{"name": "CreateFileA", "plt": iat, "libname": "kernel32.dll"}]
            if command == "aflj":
                return [{"addr": thunk}]
            if command == f"pdj 3 @ 0x{thunk:x}":
                return [
                    {"disasm": "movw ip, 0x5000", "reloc": False},
                    {"disasm": "movt ip, 0x40", "reloc": False},
                    {"disasm": "ldr pc, [ip]", "reloc": False},
                ]
            raise ValueError(f"unexpected command: {command}")

    binary = type("BinaryDouble", (), {"r2": _ImportR2(), "path": "armnt-fixture.exe"})()
    monkeypatch.setattr(
        "r2morph.mutations.api_hashing.read_pe_header",
        lambda _path: {"machine": 0x1C4, "image_base": 0x400000},
    )

    imports = APIHashingPass({"api_list": ["CreateFileA"]})._find_imports(binary)

    expect(len(imports) == 1)
    expect(imports[0]["address"] == thunk)
    expect(imports[0]["dll"] == "kernel32.dll")
    expect(imports[0]["pe_fallback_verified"] is True)
    expect(imports[0]["xref_addresses"] == [thunk, iat])


@pytest.mark.parametrize("fail_at", [_CAVE, _CALL_SITE])
def test_armnt_partial_write_restores_cave_and_callsite(
    monkeypatch: pytest.MonkeyPatch, fail_at: int
) -> None:
    binary = _MemoryBinary(fail_once_at=fail_at)
    mutation = APIHashingPass({"api_list": ["CreateFileA"]})
    monkeypatch.setattr(mutation, "_find_import_xrefs", lambda _binary, _imported: ([{"from": _CALL_SITE}], {}))
    caves = [CodeCave(_CAVE, _CAVE_SIZE, ".text", True)]
    original_cave = binary.read_bytes(_CAVE, _CAVE_SIZE)
    original_call = binary.read_bytes(_CALL_SITE, 4)

    applied, _ = mutation._apply_armnt_hashed_import(
        binary, _import(), mutation._hash_api("CreateFileA"), caves, 0
    )

    expect(not applied)
    expect(binary.read_bytes(_CAVE, _CAVE_SIZE) == original_cave)
    expect(binary.read_bytes(_CALL_SITE, 4) == original_call)
    expect(mutation._records == [])


@pytest.mark.parametrize(
    "overrides",
    [
        {"pe_fallback_verified": False},
        {"dll": "unknown"},
    ],
)
def test_armnt_mutation_fails_closed_before_writes_without_resolver_contract(overrides: dict[str, Any]) -> None:
    binary = _MemoryBinary()
    mutation = APIHashingPass({"api_list": ["CreateFileA"]})
    caves = [CodeCave(_CAVE, _CAVE_SIZE, ".text", True)]
    original_cave = binary.read_bytes(_CAVE, _CAVE_SIZE)
    original_call = binary.read_bytes(_CALL_SITE, 4)

    applied, _ = mutation._apply_armnt_hashed_import(
        binary, _import(**overrides), mutation._hash_api("CreateFileA"), caves, 0
    )

    expect(not applied)
    expect(binary.writes == [])
    expect(binary.read_bytes(_CAVE, _CAVE_SIZE) == original_cave)
    expect(binary.read_bytes(_CALL_SITE, 4) == original_call)
