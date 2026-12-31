"""PE loader fixups must survive outlining at their original locations."""

from types import SimpleNamespace

import pytest

from r2morph.mutations import function_outlining
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests._doubles.in_memory_outlining_binary import InMemoryOutliningBinary
from tests.utils.assertions import expect

_BASE = 0x400000
_ENTRY = _BASE + 0x1000
_CAVE = _BASE + 0x2000


@pytest.fixture
def pe_outlining_binary(monkeypatch):
    code = bytes.fromhex("89d883c00190909089d883c001")
    binary = InMemoryOutliningBinary(
        regions={_ENTRY: code, _CAVE: b"\x90" * 128},
        functions=[{"addr": _ENTRY, "size": 64}],
        blocks=[{"addr": _ENTRY, "size": 5}, {"addr": _ENTRY + 8, "size": 5}],
        pdj={
            address: [
                {"offset": address, "size": 2, "bytes": "89d8", "disasm": "mov eax, ebx"},
                {"offset": address + 2, "size": 3, "bytes": "83c001", "disasm": "add eax, 1"},
            ]
            for address in (_ENTRY, _ENTRY + 8)
        },
        sections=[{"name": ".text", "paddr": 0x200, "vaddr": _CAVE, "vsize": 128, "perm": "r-x"}],
    )
    monkeypatch.setattr(binary, "get_arch_info", lambda: {"format": "PE32", "arch": "x86", "bits": 32}, raising=False)
    monkeypatch.setattr(binary, "path", "fixture.exe", raising=False)
    command_json = binary.r2.cmdj
    monkeypatch.setattr(
        binary.r2, "cmdj", lambda command: {"bin": {"baddr": _BASE}} if command == "ij" else command_json(command)
    )
    image = SimpleNamespace(sections=[SimpleNamespace(offset=0x200, virtual_address=0x2000)], relocations=[])
    monkeypatch.setattr(function_outlining.PEHandler, "_parse_lief", lambda _self: image)
    return binary, image


@pytest.mark.parametrize(
    ("rva", "bits", "expected"),
    [(0x1008, 32, 0), (0x1005, 32, 0), (0x1004, 32, 1), (0x100D, 32, 1), (0x2000, 32, 0), (0x1008, 0, 1)],
)
def test_loader_fixups_protect_chunk_and_cave_bytes(pe_outlining_binary, rva, bits, expected):
    binary, image = pe_outlining_binary
    image.relocations = [SimpleNamespace(entries=[SimpleNamespace(address=rva, size=bits)])]
    original = binary.read_bytes(_ENTRY, 13), binary.read_bytes(_CAVE, 128)
    mutation = FunctionOutliningPass({"probability": 1.0, "min_chunks": 2, "max_chunks": 2})

    result = mutation.apply(binary)

    expect(result["chunks_relocated"] == expected)
    if not expected:
        expect((binary.read_bytes(_ENTRY, 13), binary.read_bytes(_CAVE, 128)) == original)
        expect(not mutation.get_records())


@pytest.mark.parametrize("metadata_failure", ["parse", "base"])
def test_unavailable_pe_loader_metadata_prevents_all_writes(pe_outlining_binary, monkeypatch, metadata_failure):
    binary, _image = pe_outlining_binary
    if metadata_failure == "parse":
        monkeypatch.setattr(function_outlining.PEHandler, "_parse_lief", lambda _self: None)
    else:
        command_json = binary.r2.cmdj
        monkeypatch.setattr(
            binary.r2,
            "cmdj",
            lambda command: {"bin": {"baddr": _BASE + 0x10000}} if command == "ij" else command_json(command),
        )
    original = binary.read_bytes(_ENTRY, 13), binary.read_bytes(_CAVE, 128)
    mutation = FunctionOutliningPass({"probability": 1.0, "min_chunks": 2, "max_chunks": 2})

    result = mutation.apply(binary)

    expect(result["chunks_relocated"] == 0)
    expect((binary.read_bytes(_ENTRY, 13), binary.read_bytes(_CAVE, 128)) == original)
    expect(not mutation.get_records())
