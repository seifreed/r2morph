from __future__ import annotations

from dataclasses import dataclass

from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect


@dataclass
class _FakeR2:
    xrefs: list[dict[str, object]] | None = None

    def cmdj(self, command: str) -> list[object]:
        if command != "axlj":
            raise ValueError(f"unexpected radare2 command: {command}")
        return self.xrefs or []


class _FakeBinary:
    def __init__(self, data: bytes, xrefs: list[dict[str, object]] | None = None) -> None:
        self.data = data
        self.r2 = _FakeR2(xrefs)

    def get_sections(self) -> list[dict[str, object]]:
        return [{"name": ".text", "vaddr": 0x1000, "size": len(self.data), "vsize": len(self.data), "perm": "-r-x"}]

    def read_bytes(self, address: int, size: int) -> bytes:
        offset = address - 0x1000
        return self.data[offset : offset + size]


def test_pe_x64_cave_finder_accepts_only_branch_over_nop_runs() -> None:
    cave_size = 64
    branch = b"\xe9" + (cave_size).to_bytes(4, "little", signed=True)
    guarded = _FakeBinary(branch + b"\x90" * cave_size + b"\xc3")

    caves = APIHashingPass._find_pe_x64_caves(guarded, min_size=32)

    expect([(cave.address, cave.size) for cave in caves] == [(0x1005, cave_size)])


def test_pe_x64_cave_finder_rejects_unguarded_byte_runs() -> None:
    unguarded = _FakeBinary(b"\xe9\x00\x10\x00\x00" + b"\x90" * 64 + b"\xc3")

    expect(APIHashingPass._find_pe_x64_caves(unguarded, min_size=32) == [])


def test_pe_x64_cave_finder_rejects_referenced_nop_runs() -> None:
    cave_size = 64
    branch = b"\xe9" + (cave_size).to_bytes(4, "little", signed=True)
    referenced = _FakeBinary(branch + b"\x90" * cave_size + b"\xc3", xrefs=[{"addr": 0x1020}])

    expect(APIHashingPass._find_pe_x64_caves(referenced, min_size=32) == [])


def test_pe_x64_cave_finder_ignores_malformed_xrefs() -> None:
    cave_size = 64
    branch = b"\xe9" + (cave_size).to_bytes(4, "little", signed=True)
    malformed = _FakeBinary(
        branch + b"\x90" * cave_size + b"\xc3",
        xrefs=[{"addr": None}, {"addr": True}, {"addr": "not-an-address"}],
    )

    caves = APIHashingPass._find_pe_x64_caves(malformed, min_size=32)

    expect([(cave.address, cave.size) for cave in caves] == [(0x1005, cave_size)])
