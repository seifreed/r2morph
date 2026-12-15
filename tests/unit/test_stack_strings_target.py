"""Target-normalization contracts for stack-string rewriting."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import pytest

from r2morph.mutations.stack_strings import (
    StackStringsPass,
    _affected_instruction_mnemonics,
    _direct_call_target,
    _direct_transfer_kind,
    _elf32_load_bias,
    _elf_is_little_endian,
    _find_pe_x86_string_reference,
    _find_string_reference,
    _parse_string_argument,
    _relative_call,
    _StackBuild,
    _StringReference,
)
from tests.utils.assertions import expect

_BITS_64 = 64
_STACK_ALIGNMENT = 16
_STACK_ENTRY_ALIGNMENT = 8
_PE_X86_CALL_SIZE = 5
_PE_X86_CLEANUP_SIZE = 4
_SECTION_ADDRESS = 0x402000
_TAIL_TARGET = 0x401120
_PE_FUNCTION_ADDRESS = 0x401000
_ELF32_FUNCTION_ADDRESS = 0x401000
_ELF32_CALL_ADDRESS = 0x401005
_ELF32_CALL_SIZE = 5
_ELF32_CALL_TARGET = 0x401200
_ELF32_CLEANUP_SIZE = 4
_STRING_DATA = b"stack-string"
_SECTION_BYTES = b"\x00" + _STRING_DATA + b"\x00"


class _ArchitectureBinary:
    """Small explicit binary double for target metadata only."""

    def __init__(self, binary_format: str, architecture: str, bits: int) -> None:
        self._arch_info = {"format": binary_format, "arch": architecture, "bits": bits}

    def get_arch_info(self) -> dict[str, Any]:
        return self._arch_info


class _SectionBinary:
    """Explicit binary double for the section-address contract."""

    def read_bytes(self, address: int, size: int) -> bytes:
        expect(address == _SECTION_ADDRESS and size == len(_SECTION_BYTES))
        return _SECTION_BYTES


class _PEReferenceBinary:
    """Minimal radare2 contract for PE x86 call-reference discovery."""

    r2 = None

    def __init__(self) -> None:
        self.r2 = self

    def cmdj(self, command: str) -> dict[str, str]:
        expect(command == "iHj")
        return {"header": "ImageBase : 0x400000"}

    def get_functions(self) -> list[dict[str, int]]:
        return [{"addr": 0x401000}]

    def get_function_disasm(self, address: int) -> list[dict[str, Any]]:
        expect(address == _PE_FUNCTION_ADDRESS)
        return [
            {"addr": 0x401000, "size": 5, "val": 0x404048, "opcode": "push 0x404048"},
            {"addr": 0x401005, "size": 5, "type": "call", "jump": 0x401200, "opcode": "call 0x401200"},
            {"addr": 0x40100A, "size": 3, "opcode": "add esp, 4"},
        ]


class _ELF32ReferenceBinary:
    """Minimal radare2 contract for ELF32 cdecl call-reference discovery."""

    def get_arch_info(self) -> dict[str, Any]:
        return {"format": "ELF32", "arch": "x86", "bits": 32}

    def get_functions(self) -> list[dict[str, int]]:
        return [{"addr": _ELF32_FUNCTION_ADDRESS}]

    def get_function_disasm(self, address: int) -> list[dict[str, Any]]:
        expect(address == _ELF32_FUNCTION_ADDRESS)
        return [
            {"addr": _ELF32_FUNCTION_ADDRESS, "size": _ELF32_CALL_SIZE, "val": 0x4000B4, "opcode": "push 0x4000b4"},
            {
                "addr": _ELF32_CALL_ADDRESS,
                "size": _ELF32_CALL_SIZE,
                "type": "call",
                "jump": _ELF32_CALL_TARGET,
                "opcode": f"call {_ELF32_CALL_TARGET:#x}",
            },
            {"addr": _ELF32_CALL_ADDRESS + _ELF32_CALL_SIZE, "size": 3, "opcode": "add esp, 4"},
        ]


def test_stack_strings_accepts_hyphenated_x86_64_elf_metadata() -> None:
    binary = _ArchitectureBinary("ELF", "x86-64", _BITS_64)

    expect(StackStringsPass._supports_apply_target(binary))


def test_stack_strings_accepts_radare2_x86_64_elf_metadata() -> None:
    binary = _ArchitectureBinary("ELF", "x86", _BITS_64)

    expect(StackStringsPass._supports_apply_target(binary))


def _elf32_x86_header(*, file_type: int = 2, machine: int = 3, data_encoding: int = 1) -> bytes:
    header = bytearray(52)
    header[:7] = b"\x7fELF\x01" + bytes([data_encoding, 1])
    header[16:18] = file_type.to_bytes(2, "little")
    header[18:20] = machine.to_bytes(2, "little")
    return bytes(header)


def _macho_i386_header(*, cpu_type: int = 7, cpu_subtype: int = 3, file_type: int = 1) -> bytes:
    return (
        b"\xce\xfa\xed\xfe"
        + cpu_type.to_bytes(4, "little", signed=True)
        + cpu_subtype.to_bytes(4, "little", signed=True)
        + file_type.to_bytes(4, "little")
    )


def test_stack_strings_accepts_elf_x86_32_fixed_executable_header(tmp_path: Any) -> None:
    path = tmp_path / "i386-executable"
    path.write_bytes(_elf32_x86_header())
    binary = SimpleNamespace(path=path, get_arch_info=lambda: {"format": "ELF32", "arch": "x86", "bits": 32})

    expect(StackStringsPass._supports_apply_target(binary))


@pytest.mark.parametrize(
    ("file_type", "machine", "data_encoding"),
    ((3, 3, 1), (2, 40, 1), (2, 3, 2)),
    ids=("pie", "wrong-machine", "big-endian"),
)
def test_stack_strings_rejects_elf_x86_32_header_mismatch(
    tmp_path: Any, file_type: int, machine: int, data_encoding: int
) -> None:
    path = tmp_path / "mismatched-i386"
    path.write_bytes(_elf32_x86_header(file_type=file_type, machine=machine, data_encoding=data_encoding))
    binary = SimpleNamespace(path=path, get_arch_info=lambda: {"format": "ELF32", "arch": "x86", "bits": 32})

    expect(not StackStringsPass._supports_apply_target(binary))


def test_elf32_load_bias_rejects_truncated_program_headers(tmp_path: Any) -> None:
    path = tmp_path / "truncated-elf32"
    path.write_bytes(b"\x7fELF\x01\x01" + bytes(20))
    get_xrefs_to = Mock(return_value=[])
    binary = SimpleNamespace(
        path=path,
        get_arch_info=lambda: {"format": "ELF32", "arch": "x86", "bits": 32},
        get_xrefs_to=get_xrefs_to,
    )

    expect(_elf32_load_bias(binary) is None and _find_string_reference(binary, 0x1000) is None)
    expect(not get_xrefs_to.called)


def test_stack_strings_accepts_radare2_x86_64_macho_metadata() -> None:
    binary = _ArchitectureBinary("MACH064", "x86", _BITS_64)

    expect(StackStringsPass._supports_apply_target(binary))


def test_stack_strings_accepts_macho_i386_object_header(tmp_path: Any) -> None:
    path = tmp_path / "i386-object"
    path.write_bytes(_macho_i386_header())
    binary = SimpleNamespace(path=path, get_arch_info=lambda: {"format": "MACH0", "arch": "x86", "bits": 32})

    expect(StackStringsPass._supports_apply_target(binary))


@pytest.mark.parametrize(
    ("cpu_type", "cpu_subtype", "file_type"),
    ((12, 9, 1), (7, 8, 1), (7, 3, 2)),
    ids=("wrong-cpu-type", "wrong-cpu-subtype", "linked-image"),
)
def test_stack_strings_rejects_macho_i386_header_mismatch(
    tmp_path: Any, cpu_type: int, cpu_subtype: int, file_type: int
) -> None:
    path = tmp_path / "mismatched-i386-macho"
    path.write_bytes(_macho_i386_header(cpu_type=cpu_type, cpu_subtype=cpu_subtype, file_type=file_type))
    binary = SimpleNamespace(path=path, get_arch_info=lambda: {"format": "MACH0", "arch": "x86", "bits": 32})

    expect(not StackStringsPass._supports_apply_target(binary))


def test_stack_strings_accepts_pe_x86_64_target_metadata() -> None:
    binary = _ArchitectureBinary("PE32+", "x86", _BITS_64)

    expect(StackStringsPass._supports_apply_target(binary))


def test_stack_strings_discovers_r2_vaddr_section() -> None:
    strings = StackStringsPass(config={"min_length": 4})._find_strings_in_section(
        _SectionBinary(),
        {"name": ".rodata", "vaddr": _SECTION_ADDRESS, "size": len(_SECTION_BYTES)},
    )

    expect(bool(strings) and strings[0]["address"] == _SECTION_ADDRESS + 1 and strings[0]["data"] == _STRING_DATA)


def test_stack_strings_discovers_macho_cstring_section() -> None:
    strings = StackStringsPass(config={"min_length": 4})._find_strings_in_section(
        _SectionBinary(),
        {"name": "2.__TEXT.__cstring", "vaddr": _SECTION_ADDRESS, "size": len(_SECTION_BYTES)},
    )

    expect(bool(strings) and strings[0]["address"] == _SECTION_ADDRESS + 1 and strings[0]["data"] == _STRING_DATA)


def test_stack_strings_skips_debug_sections() -> None:
    expect(
        StackStringsPass(config={"min_length": 4})._find_strings_in_section(
            _SectionBinary(),
            {"name": ".debug_info", "vaddr": _SECTION_ADDRESS, "size": len(_SECTION_BYTES)},
        )
        == []
    )


def test_stack_strings_parses_compiler_static_argument() -> None:
    parsed = _parse_string_argument({"opcode": "mov edi, str.stack_string_native"})

    expect(parsed == ("rdi", "mov edi, str.stack_string_native"))


def test_stack_strings_accepts_direct_tail_jump_target() -> None:
    expect(_direct_call_target({"type": "jmp", "jump": _TAIL_TARGET}) == _TAIL_TARGET)


def test_stack_strings_identifies_tail_jump_transfer_kind() -> None:
    expect(_direct_transfer_kind({"type": "jmp", "jump": _TAIL_TARGET}) == "jmp")


def test_stack_strings_tail_jump_bridge_aligns_nested_call_and_restores_stack() -> None:
    stack_pass = StackStringsPass({"encoding": "xor_single"})
    build = _StackBuild(b"hello", b"\x01" * 6, 0x42, 3, ())
    reference = _StringReference(
        function_address=0x401000,
        reference_address=0x401010,
        reference_text="lea rdi, [rip + string]; jmp target",
        register="rdi",
        call_target=0x401100,
        continuation=0x401015,
        span=5,
        transfer_kind="jmp",
    )

    instructions = stack_pass._stack_stub_instructions(build, reference)
    allocation = int(instructions[0].removeprefix("sub rsp, "))

    expect(
        allocation % _STACK_ALIGNMENT == _STACK_ENTRY_ALIGNMENT
        and instructions[-2] == f"add rsp, {allocation}"
        and instructions[-1] == "ret"
    )


def test_stack_strings_pe_x86_reference_accepts_rva_and_virtual_addresses() -> None:
    for section_address in (0x4048, 0x404048):
        reference = _find_pe_x86_string_reference(_PEReferenceBinary(), section_address)
        expect(
            reference is not None
            and reference.reference_address == _PE_FUNCTION_ADDRESS + _PE_X86_CALL_SIZE
            and reference.span == _PE_X86_CALL_SIZE
            and reference.continuation == _PE_FUNCTION_ADDRESS + _PE_X86_CALL_SIZE * 2
            and reference.caller_cleanup_bytes == _PE_X86_CLEANUP_SIZE
        )


def test_stack_strings_elf32_reference_accepts_section_and_virtual_addresses() -> None:
    binary = _ELF32ReferenceBinary()
    with patch("r2morph.mutations.stack_strings._elf32_load_bias", return_value=0x400000):
        references = [_find_string_reference(binary, address) for address in (0xB4, 0x4000B4)]

    expect(
        all(
            reference is not None
            and reference.reference_address == _ELF32_CALL_ADDRESS
            and reference.span == _ELF32_CALL_SIZE
            and reference.call_target == _ELF32_CALL_TARGET
            and reference.caller_cleanup_bytes == _ELF32_CLEANUP_SIZE
            for reference in references
        )
    )


def test_elf_endian_probe_rejects_truncated_headers(tmp_path: Path) -> None:
    path = tmp_path / "header"
    binary = SimpleNamespace(path=path)

    path.write_bytes(b"\x7fELF\x02\x01")
    expect(_elf_is_little_endian(binary))
    path.write_bytes(b"\x7fELF\x02")
    expect(not _elf_is_little_endian(binary))
    path.write_bytes(b"\x7fELF\x02\x02")
    expect(not _elf_is_little_endian(binary))


def test_relative_call_encodes_a_position_independent_bridge() -> None:
    expect(_relative_call(0x401005, 0x401200) == b"\xe8\xf6\x01\x00\x00")


def test_stack_strings_catalogues_source_and_stub_instructions() -> None:
    reference = _StringReference(
        function_address=0x401000,
        reference_address=0x401010,
        reference_text="lea rdi, [rip + string]",
        register="rdi",
        call_target=0x401100,
        continuation=0x401020,
        span=5,
        transfer_kind="call",
    )

    expect(
        _affected_instruction_mnemonics(reference, "xor_single") == ["add", "call", "jmp", "lea", "mov", "sub", "xor"]
    )
