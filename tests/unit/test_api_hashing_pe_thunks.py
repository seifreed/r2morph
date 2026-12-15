"""PE import thunks must be resolved from verified indirect-jump operands."""

from __future__ import annotations

import pytest

from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect

_X86_CALLSITE = 0x402000
_X86_IAT_VA = 0x401000
_X86_CALL_SIZE = 6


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


def test_find_imports_resolves_pe_x86_iat_thunk_without_matching_function_symbol(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    thunk = 0x402000
    iat_rva = 0x1000
    iat_va = 0x401000

    class _X86R2:
        def cmdj(self, command: str):
            if command == "ij":
                return {"bin": {"bintype": "pe", "bits": "32"}}
            if command == "iij":
                return [{"name": "GetCurrentProcessId", "plt": iat_rva, "libname": "kernel32.dll"}]
            if command == "aflj":
                return [{"name": "sym._direct_call", "addr": 0x401100, "size": _X86_CALL_SIZE - 1}]
            if command == "iSj":
                return [{"vaddr": 0x401000, "size": 0x3000, "perm": "-r-x"}]
            if command == f"pdj {_X86_CALL_SIZE - 1} @ 0x401100":
                return [
                    {
                        "addr": 0x401100,
                        "size": _X86_CALL_SIZE - 1,
                        "opcode": "call 0x402000",
                        "bytes": "e8fb0e0000",
                    }
                ]
            if command == f"pdj 1 @ 0x{thunk:x}":
                return [{"type": "mjmp", "ptr": iat_va}]
            raise AssertionError(f"unexpected radare2 command: {command}")

    class _X86Binary:
        r2 = _X86R2()
        path = "unused.exe"

        @staticmethod
        def read_bytes(address: int, size: int) -> bytes:
            expect(address == thunk and size == _X86_CALL_SIZE)
            return b"\xff\x25" + iat_va.to_bytes(4, "little")

    monkeypatch.setattr(
        "r2morph.mutations.api_hashing.read_pe_header",
        lambda _path: {"image_base": 0x400000, "is_pe32_plus": False, "machine": 0x14C},
    )

    imports = APIHashingPass({"api_list": ["GetCurrentProcessId"]})._find_imports(_X86Binary())

    expect(len(imports) == 1, repr(imports))
    expect(imports[0]["address"] == thunk)
    expect(imports[0]["xref_addresses"] == [thunk])
    expect(imports[0]["pe_verified_call_sites"] == [0x401100])
    expect(imports[0]["pe_fallback_verified"] is True)
    expect(imports[0]["pe_fallback_is_iat"] is False)


def test_find_imports_rejects_non_thunk_xref_as_pe_x86_import_thunk(monkeypatch: pytest.MonkeyPatch) -> None:
    thunk = 0x402000
    iat_rva = 0x1000
    iat_va = 0x401000

    class _X86R2:
        def cmdj(self, command: str):  # noqa: PLR0911 - command fixture maps each mocked radare2 request.
            if command == "ij":
                return {"bin": {"bintype": "pe", "bits": "32"}}
            if command == "iij":
                return [{"name": "GetCurrentProcessId", "plt": iat_rva, "libname": "kernel32.dll"}]
            if command == "aflj":
                return []
            if command == "iSj":
                return [{"vaddr": 0x401000, "size": 0x3000, "perm": "-r-x"}]
            if command in {f"axtj @ {iat_rva}", f"axtj @ {iat_va}"}:
                return [{"from": thunk, "type": "DATA"}]
            if command == f"pdj 1 @ 0x{thunk:x}":
                return [{"type": "uop", "ptr": iat_va}]
            if command == "pdj 1 @ 0x1000":
                return []
            raise AssertionError(f"unexpected radare2 command: {command}")

    class _X86Binary:
        r2 = _X86R2()
        path = "unused.exe"

        @staticmethod
        def read_bytes(address: int, size: int) -> bytes:
            expect(address == thunk and size == _X86_CALL_SIZE)
            return b"\x90" * size

    monkeypatch.setattr(
        "r2morph.mutations.api_hashing.read_pe_header",
        lambda _path: {"image_base": 0x400000, "is_pe32_plus": False, "machine": 0x14C},
    )

    imports = APIHashingPass({"api_list": ["GetCurrentProcessId"]})._find_imports(_X86Binary())

    expect(len(imports) == 1)
    expect(imports[0]["address"] == iat_rva)
    expect(imports[0]["pe_fallback_verified"] is False)


@pytest.mark.parametrize("iat_operand", [0x401000, 0xDEADBEEF])
def test_find_imports_requires_pe_x86_direct_iat_operand_match(
    monkeypatch: pytest.MonkeyPatch, iat_operand: int
) -> None:
    call_site = _X86_CALLSITE

    class _X86R2:
        def cmdj(self, command: str):
            if command == "ij":
                return {"bin": {"bintype": "pe", "bits": "32"}}
            if command == "iij":
                return [{"name": "malloc", "plt": 0x1000, "libname": "kernel32.dll"}]
            if command == "aflj":
                return []
            if command == "iSj":
                return []
            if command in {"axtj @ 4096", "axtj @ 4198400"}:
                return [{"from": call_site, "type": "CALL"}]
            if command == "pdj 1 @ 0x1000":
                return []
            raise AssertionError(f"unexpected radare2 command: {command}")

    class _X86Binary:
        r2 = _X86R2()
        path = "unused.exe"

        @staticmethod
        def read_bytes(address: int, size: int) -> bytes:
            expect(address == call_site)
            expect(size == _X86_CALL_SIZE)
            return b"\xff\x15" + iat_operand.to_bytes(4, "little")

    monkeypatch.setattr(
        "r2morph.mutations.api_hashing.read_pe_header",
        lambda _path: {"image_base": 0x400000, "is_pe32_plus": False, "machine": 0x14C},
    )

    imports = APIHashingPass({"api_list": ["malloc"]})._find_imports(_X86Binary())

    expect(len(imports) == 1)
    expect(imports[0]["pe_fallback_verified"] is (iat_operand == _X86_IAT_VA))
    expect(imports[0]["pe_fallback_is_iat"] is (iat_operand == _X86_IAT_VA))


def test_direct_iat_call_scan_finds_decoded_x86_call_when_xrefs_are_missing() -> None:
    class _ScanR2:
        def cmdj(self, command: str):
            if command.startswith("axtj @"):
                return []
            if command == "iSj":
                return [{"vaddr": 0x1000, "size": 0x1000, "perm": "-r-x"}]
            if command == "aflj":
                return [{"addr": 0x1100, "size": 7}]
            if command == "pdj 7 @ 0x1100":
                return [
                    {
                        "addr": 0x1100,
                        "size": 6,
                        "bytes": "ff1500104000",
                        "opcode": "call dword [0x401000]",
                        "type": "ucall",
                    },
                    {"addr": 0x1106, "size": 1, "bytes": "c3", "opcode": "ret", "type": "ret"},
                ]
            raise AssertionError(f"unexpected radare2 command: {command}")

    binary = type("BinaryDouble", (), {"r2": _ScanR2()})()

    expect(APIHashingPass._has_verified_pe_iat_callsite(binary, {0x1000, _X86_IAT_VA}, is_x64=False))


@pytest.mark.parametrize("operand", [0x1000, 0xDEADBEEF])
def test_direct_iat_call_scan_rejects_nonmatching_x86_operand(operand: int) -> None:
    class _ScanR2:
        def cmdj(self, command: str):
            if command.startswith("axtj @"):
                return []
            if command == "iSj":
                return [{"vaddr": 0x1000, "size": 0x1000, "perm": "-r-x"}]
            if command == "aflj":
                return [{"addr": 0x1100, "size": 7}]
            if command == "pdj 7 @ 0x1100":
                return [
                    {
                        "addr": 0x1100,
                        "size": 6,
                        "bytes": "ff15" + operand.to_bytes(4, "little").hex(),
                        "opcode": "call dword [0x401000]",
                        "type": "ucall",
                    }
                ]
            raise AssertionError(f"unexpected radare2 command: {command}")

    binary = type("BinaryDouble", (), {"r2": _ScanR2()})()

    expect(not APIHashingPass._has_verified_pe_iat_callsite(binary, {_X86_IAT_VA}, is_x64=False))


def test_direct_iat_call_scan_fails_closed_for_oversized_function(monkeypatch: pytest.MonkeyPatch) -> None:
    class _ScanR2:
        def cmdj(self, command: str):
            if command.startswith("axtj @"):
                return []
            if command == "iSj":
                return [{"vaddr": 0x1000, "size": 0x2000, "perm": "-r-x"}]
            if command == "aflj":
                return [{"addr": 0x1100, "size": 7}]
            raise AssertionError(f"oversized function must not be disassembled: {command}")

    monkeypatch.setattr("r2morph.mutations.api_hashing._PE_IAT_SCAN_MAX_FUNCTION_BYTES", 6)
    binary = type("BinaryDouble", (), {"r2": _ScanR2()})()

    expect(not APIHashingPass._has_verified_pe_iat_callsite(binary, {_X86_IAT_VA}, is_x64=False))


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
