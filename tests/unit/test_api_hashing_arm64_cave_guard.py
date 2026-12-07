from __future__ import annotations

from typing import Any

from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect

_CAVE_START = 0x1020
_CAVE_SIZE = 8
_BRANCH_ADDRESS = _CAVE_START - 4
_CAVE_END = _CAVE_START + _CAVE_SIZE
_INSTRUCTION_SIZE = 4
_ARM64_RET = bytes.fromhex("c0035fd6")


class _R2:
    def cmdj(self, _command: str) -> list[dict[str, Any]]:
        return []


class _Binary:
    r2 = _R2()

    def read_bytes(self, address: int, size: int) -> bytes:
        branch = APIHashingPass._encode_arm64_branch(_BRANCH_ADDRESS, _CAVE_END, link=False)
        if size != _INSTRUCTION_SIZE:
            return b""
        if address == _BRANCH_ADDRESS:
            return branch or b""
        return _ARM64_RET if address == _CAVE_END else b""

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        raise AssertionError("cave guard verification must not depend on function discovery")


def test_arm64_cave_guard_disassembles_the_guard_range_without_function_analysis() -> None:
    expect(APIHashingPass._arm64_cave_guard_is_safe(_Binary(), _Binary.r2, _CAVE_START, _CAVE_SIZE))
