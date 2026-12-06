"""PE import thunks must be resolved from verified indirect-jump operands."""

from __future__ import annotations

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect


class _R2:
    def __init__(self, *, bits: str, iat: int, thunk: int, target: int) -> None:
        self.bits = bits
        self.iat = iat
        self.thunk = thunk
        self.target = target

    def cmdj(self, command: str):
        if command == "ij":
            return {"bin": {"bintype": "pe", "bits": self.bits}}
        if command == "iij":
            return [{"name": "malloc", "plt": self.iat}]
        if command == "aflj" and self.bits == "32":
            return [{"name": "sym._malloc", "addr": self.thunk}]
        if command == f"axtj @ {self.iat}":
            return [{"type": "DATA", "from": self.thunk, "opcode": "jmp qword ptr [...]"}]
        if command == f"pdj 1 @ 0x{self.thunk:x}":
            return [{"type": "mjmp" if self.bits == "32" else "irjmp", "ptr": self.target}]
        raise AssertionError(f"unexpected radare2 command: {command}")


@pytest.mark.parametrize(
    ("bits", "image_base", "iat", "iat_target"),
    [
        ("64", 0x140000000, 0x140001000, 0x140001000),
        ("32", 0x400000, 0x1000, 0x401000),
    ],
)
def test_find_imports_resolves_verified_pe_iat_jump_thunks(
    monkeypatch: pytest.MonkeyPatch,
    bits: str,
    image_base: int,
    iat: int,
    iat_target: int,
) -> None:
    thunk = 0x140002000 if bits == "64" else 0x402000
    binary = type(
        "BinaryDouble",
        (),
        {"r2": _R2(bits=bits, iat=iat, thunk=thunk, target=iat_target), "path": "unused.exe"},
    )()
    monkeypatch.setattr(
        "r2morph.mutations.api_hashing.read_pe_header",
        lambda _path: {"image_base": image_base, "is_pe32_plus": bits == "64"},
    )

    imports = APIHashingPass({"api_list": ["malloc"]})._find_imports(binary)

    expect(
        imports
        == [
            {
                "name": "malloc",
                "address": thunk,
                "type": "UNKNOWN",
                "dll": "unknown",
                "xref_addresses": [thunk, iat],
            }
        ]
    )


def test_indirect_jump_without_pointer_is_not_a_verified_thunk() -> None:
    expect(APIHashingPass._indirect_jump_target([{"type": "irjmp"}]) is None)


def test_find_import_xrefs_combines_thunk_and_direct_iat_references() -> None:
    class _XrefR2:
        def cmdj(self, command: str):
            if command == "axtj @ 100":
                return [{"from": 1, "type": "CALL"}]
            if command == "axtj @ 200":
                return [{"from": 2, "type": "CALL"}]
            raise AssertionError(f"unexpected radare2 command: {command}")

    binary = type("BinaryDouble", (), {"r2": _XrefR2()})()

    xrefs, diagnostics = APIHashingPass._find_import_xrefs(
        binary,
        {"address": 100, "xref_addresses": [100, 200]},
    )

    expect(xrefs == [{"from": 1, "type": "CALL"}, {"from": 2, "type": "CALL"}])
    expect(diagnostics == {"xref_lookup": "ok"})
