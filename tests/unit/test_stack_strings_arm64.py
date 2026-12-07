from __future__ import annotations

from typing import Any

from r2morph.mutations.stack_strings import StackStringsPass, _arm64_branch, _find_arm64_string_reference
from tests.utils.assertions import expect

_FUNCTION_ADDRESS = 0x1000
_STRING_ADDRESS = 0x2020
_CALL_TARGET = 0x1800
_ADRP_ADD_CALL_SPAN_BYTES = 12
_ARM64_BITS = 64


class _Arm64ReferenceBinary:
    def __init__(
        self,
        instructions: list[dict[str, Any]],
        reference_address: int = 0x1000,
        additional_reference_addresses: tuple[int, ...] = (),
    ) -> None:
        self.instructions = instructions
        self.reference_addresses = (reference_address, *additional_reference_addresses)

    def get_xrefs_to(self, _address: int) -> list[dict[str, int]]:
        return [{"from": address, "fcn_addr": 0x1000} for address in self.reference_addresses]

    def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
        return self.instructions

    def get_arch_info(self) -> dict[str, str]:
        return {"format": "ELF"}


def test_arm64_string_reference_accepts_direct_adrp_add_call_sequence() -> None:
    binary = _Arm64ReferenceBinary(
        [
            {"addr": 0x1000, "size": 4, "opcode": "adrp x0, 0x2000"},
            {"addr": 0x1004, "size": 4, "opcode": "add x0, x0, 0x20"},
            {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        ]
    )

    reference = _find_arm64_string_reference(
        _Arm64ReferenceBinary(binary.instructions, _FUNCTION_ADDRESS + 4), _STRING_ADDRESS
    )

    expect(reference is not None and reference.reference_address == _FUNCTION_ADDRESS)
    expect(
        reference is not None
        and reference.span == _ADRP_ADD_CALL_SPAN_BYTES
        and reference.continuation == _FUNCTION_ADDRESS + _ADRP_ADD_CALL_SPAN_BYTES
    )

    reference = _find_arm64_string_reference(binary, _STRING_ADDRESS)
    expect(reference is not None and reference.reference_address == _FUNCTION_ADDRESS)


def test_arm64_string_reference_deduplicates_xrefs_from_one_argument_setup() -> None:
    instructions = [
        {"addr": 0x1000, "size": 4, "opcode": "adrp x0, 0x2000"},
        {"addr": 0x1004, "size": 4, "opcode": "add x0, x0, 0x20"},
        {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
    ]
    binary = _Arm64ReferenceBinary(instructions, 0x1000, (0x1004,))

    reference = _find_arm64_string_reference(binary, _STRING_ADDRESS)

    expect(reference is not None and reference.reference_address == _FUNCTION_ADDRESS)
    expect(reference is not None and reference.call_target == _CALL_TARGET)


def test_arm64_string_reference_rejects_xrefs_from_distinct_calls() -> None:
    instructions = [
        {"addr": 0x1000, "size": 4, "opcode": "adrp x0, 0x2000"},
        {"addr": 0x1004, "size": 4, "opcode": "add x0, x0, 0x20"},
        {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        {"addr": 0x1010, "size": 4, "opcode": "adrp x0, 0x2000"},
        {"addr": 0x1014, "size": 4, "opcode": "add x0, x0, 0x20"},
        {"addr": 0x1018, "size": 4, "opcode": "bl 0x1900", "type": "call", "jump": 0x1900},
    ]
    binary = _Arm64ReferenceBinary(instructions, 0x1000, (0x1010,))

    expect(_find_arm64_string_reference(binary, _STRING_ADDRESS) is None)


def test_arm64_string_reference_rejects_non_direct_or_interrupted_sequences() -> None:
    for instructions in (
        [
            {"addr": 0x1000, "size": 4, "opcode": "adrp x1, 0x2000"},
            {"addr": 0x1004, "size": 4, "opcode": "add x0, x1, 0x20"},
            {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        ],
        [
            {"addr": 0x1000, "size": 4, "opcode": "adr x0, 0x2020"},
            {"addr": 0x1004, "size": 4, "opcode": "mov x1, x0"},
            {"addr": 0x1008, "size": 4, "opcode": "bl 0x1800", "type": "call", "jump": 0x1800},
        ],
    ):
        expect(_find_arm64_string_reference(_Arm64ReferenceBinary(instructions), _STRING_ADDRESS) is None)


def test_arm64_branch_encoder_checks_alignment_and_range() -> None:
    expect(_arm64_branch(0x1000, 0x1004) == b"\x01\x00\x00\x14")
    expect(_arm64_branch(0x1000, 0x1002) is None)
    expect(_arm64_branch(0x1000, 0x09000000) is None)


def test_stack_strings_accepts_only_little_endian_pe32_plus_arm64() -> None:
    class _Binary:
        def __init__(self, arch_info: dict[str, Any]) -> None:
            self.arch_info = arch_info

        def get_arch_info(self) -> dict[str, Any]:
            return self.arch_info

    supported = {
        "format": "PE32+",
        "arch": "arm",
        "bits": 64,
        "machine": "ARM64",
        "endian": "little",
    }
    expect(StackStringsPass._supports_apply_target(_Binary(supported)))
    for key, value in (("bits", 32), ("machine", "AMD64"), ("endian", "big"), ("format", "PE32")):
        unsupported = dict(supported, **{key: value})
        expect(not StackStringsPass._supports_apply_target(_Binary(unsupported)), f"accepted {unsupported}")
