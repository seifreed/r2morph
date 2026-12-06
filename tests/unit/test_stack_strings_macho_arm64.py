from __future__ import annotations

from typing import Any

from r2morph.mutations.stack_strings import StackStringsPass, _find_string_reference
from tests.utils.assertions import expect

_ADR_CALL_SPAN_BYTES = 8


class _MachOReferenceBinary:
    def __init__(self, arch_info: dict[str, Any], instructions: list[dict[str, Any]]) -> None:
        self.arch_info = arch_info
        self.instructions = instructions

    def get_arch_info(self) -> dict[str, Any]:
        return self.arch_info

    def get_xrefs_to(self, _address: int) -> list[dict[str, int]]:
        return [{"from": 0x1000, "fcn_addr": 0x1000}]

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        return self.instructions


def test_stack_strings_accepts_only_little_endian_macho_arm64() -> None:
    class _Binary:
        def __init__(self, arch_info: dict[str, Any]) -> None:
            self.arch_info = arch_info

        def get_arch_info(self) -> dict[str, Any]:
            return self.arch_info

    supported = {"format": "MACH064", "arch": "arm", "bits": 64, "machine": "all", "endian": "little"}
    expect(StackStringsPass._supports_apply_target(_Binary(supported)))
    for key, value in (("bits", 32), ("endian", "big"), ("format", "MACH0"), ("arch", "mips")):
        unsupported = dict(supported, **{key: value})
        expect(not StackStringsPass._supports_apply_target(_Binary(unsupported)), f"accepted {unsupported}")


def test_macho_arm64_string_reference_requires_a_unique_direct_setup_then_bl() -> None:
    arch_info = {"format": "MACH064", "arch": "arm", "bits": 64, "endian": "little"}
    direct_adr = _MachOReferenceBinary(
        arch_info,
        [
            {"addr": 0x1000, "size": 4, "opcode": "adr x0, 0x2020"},
            {"addr": 0x1004, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        ],
    )
    reference = _find_string_reference(direct_adr, 0x2020)
    expect(reference is not None and reference.register == "x0" and reference.span == _ADR_CALL_SPAN_BYTES)

    interrupted = _MachOReferenceBinary(
        arch_info,
        [
            {"addr": 0x1000, "size": 4, "opcode": "adr x0, 0x2020"},
            {"addr": 0x1004, "size": 4, "opcode": "mov x1, x0"},
            {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        ],
    )
    expect(_find_string_reference(interrupted, 0x2020) is None)
