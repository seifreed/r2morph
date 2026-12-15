"""
Stack Strings - Hide static strings by constructing them on the stack.

Transforms static string literals into dynamic stack construction,
evading string detection in static analysis and making strings
harder to find in memory dumps.

Example transformation:

    Original:
        push "Hello"
        push "Hello World"
        call printf

    Transformed:
        sub rsp, 12       ; allocate space
        mov byte [rsp+0], 'H'
        mov byte [rsp+1], 'e'
        mov byte [rsp+2], 'l'
        mov byte [rsp+3], 'l'
        mov byte [rsp+4], 'o'
        mov byte [rsp+5], ' '
        mov byte [rsp+6], 'W'
        ...               ; build on stack runtime
        lea rcx, [rsp]    ; pointer to constructed string
        call printf
        add rsp, 12       ; cleanup

Advanced techniques:
    - XOR encryption with single key
    - XOR with rolling key (key changes each byte)
    - Custom encoding schemes
    - Interleaved construction (mix with junk instructions)
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass
from typing import Any

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.stack_strings_helpers import (
    EncodingScheme,
    StackStringOptions,
    _add_shift_decode_loop_x64,
    _format_plain_stack_byte,
    _xor_rolling_decode_loop_x64,
    _xor_single_decode_loop_x64,
    add_shift_encode,
    find_printable_strings,
    generate_aes_decode_asm_x64,
    generate_aes_decode_asm_x86,
    generate_stack_string_x64,
    generate_stack_string_x86,
    xor_bytes,
    xor_rolling,
)
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_injector import CodeCaveInjector

logger = logging.getLogger(__name__)

_RELATIVE_JUMP_SIZE = 5
_MAX_STRINGS_PER_BINARY = 32
_X86_64_BITS = 64
_X86_32_BITS = 32
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARMNT_MACHINE = 0x1C4
_THUMB_BITS = 16
_THUMB_LITERAL_INSTRUCTION_SIZE_BYTES = 2
_THUMB_BRANCH_INSTRUCTION_SIZE_BYTES = 4
_THUMB_NOP = b"\x00\xbf"
_ARM32_WORD_SIZE_BYTES = 4
_ARM32_REGISTER_ARGUMENTS = 4
_ARM32_STACK_ALIGNMENT = 8
_ARM32_MAX_GENERAL_REGISTER = 12
_ARM32_BITS = 32
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_NOP = b"\x00\xf0\x20\xe3"
_ARM32_LITERAL_LDR_MASK = 0xFF7FF000
_ARM32_LITERAL_LDR_OPCODE = 0xE51F0000
_ARM32_BL_MASK = 0xFF000000
_ARM32_BL_OPCODE = 0xEB000000
_MACH0_HEADER_SIZE = 28
_MACH0_MAGIC_32 = 0xFEEDFACE
_MACH0_MAGIC_32_BYTES = b"\xce\xfa\xed\xfe"
_MACH0_HEADER_SIZE_64 = 32
_MACH0_MAGIC_64_BYTES = b"\xcf\xfa\xed\xfe"
_MACH0_LOAD_COMMAND_HEADER_SIZE = 8
_MACH0_FILETYPE_PRELOAD = 5
_MACH0_CPU_TYPE_ARM = 12
_MACH0_CPU_TYPE_I386 = 7
_MACH0_CPU_SUBTYPE_I386_ALL = 3
_MACH0_FILETYPE_OBJECT = 1
_MACH0_I386_HEADER_SIZE = 16
_MACH0_MAX_LOAD_COMMANDS = 4096
_MACH0_LC_SEGMENT = 1
_MACH0_LC_SEGMENT_64 = 0x19
_MACH0_SEGMENT_64_COMMAND_SIZE = 72
_MACH0_LC_DYSYMTAB = 0xB
_MACH0_LC_DYLD_INFO = 0x22
_MACH0_LC_DYLD_INFO_ONLY = 0x80000022
_MACH0_LC_LOAD_DYLIB = 0xC
_MACH0_LC_ID_DYLIB = 0xD
_MACH0_LC_LOAD_DYLINKER = 0xE
_MACH0_LC_ID_DYLINKER = 0xF
_MACH0_LC_LAZY_LOAD_DYLIB = 0x20
_MACH0_LC_DYLD_ENVIRONMENT = 0x27
_MACH0_LC_LOAD_WEAK_DYLIB = 0x80000018
_MACH0_LC_RPATH = 0x8000001C
_MACH0_LC_REEXPORT_DYLIB = 0x8000001F
_MACH0_LC_LOAD_UPWARD_DYLIB = 0x80000023
_MACH0_LC_DYLD_CHAINED_FIXUPS = 0x80000034
_MACH0_LC_DYLD_EXPORTS_TRIE = 0x80000033
_MACH0_DYNAMIC_LINK_COMMANDS = frozenset(
    {
        _MACH0_LC_DYLD_INFO,
        _MACH0_LC_DYLD_INFO_ONLY,
        _MACH0_LC_DYLD_CHAINED_FIXUPS,
        _MACH0_LC_DYLD_EXPORTS_TRIE,
        _MACH0_LC_LOAD_DYLIB,
        _MACH0_LC_ID_DYLIB,
        _MACH0_LC_LOAD_DYLINKER,
        _MACH0_LC_ID_DYLINKER,
        _MACH0_LC_LAZY_LOAD_DYLIB,
        _MACH0_LC_DYLD_ENVIRONMENT,
        _MACH0_LC_LOAD_WEAK_DYLIB,
        _MACH0_LC_RPATH,
        _MACH0_LC_REEXPORT_DYLIB,
        _MACH0_LC_LOAD_UPWARD_DYLIB,
    }
)
_MACH0_SEGMENT_COMMAND_SIZE = 56
_MACH0_SECTION_SIZE = 68
_MACH0_DYSYMTAB_COMMAND_SIZE = 80
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_ASCII_SPACE = 0x20
_PRINTABLE_ASCII_MAX = 0x7E
_BYTE_MASK = 0xFF
_ELF32_PHDR_OFFSET_FIELD = 28
_ELF32_PHDR_SIZE_FIELD = 14
_ELF32_PHDR_COUNT_FIELD = 16
_ELF32_HEADER_TAIL_SIZE = 18
_ELF_ENDIAN_HEADER_SIZE = 6
_ELF32_PHDR_FIELDS_SIZE = 12
_ELF32_PHDR_MIN_SIZE = 32
_ELF32_HEADER_SIZE = 52
_ELF32_SHDR_MIN_SIZE = 40
_ELF32_ET_EXEC = 2
_ELF32_EM_386 = 3
_ELF32_WORD_SIZE_BYTES = 4
_ELF32_MACHINE_ARM = 40
_ELF32_PT_DYNAMIC = 2
_ELF32_PT_INTERP = 3
_ELF32_PT_ARM_EXIDX = 0x70000001
_ELF32_PT_GNU_EH_FRAME = 0x6474E550
_ELF32_SHT_RELA = 4
_ELF32_SHT_REL = 9
_ELF32_SHT_RELR = 19
_ELF32_SHT_ARM_EXIDX = 0x70000001
_INSTRUCTION_MNEMONIC_AND_OPERANDS = 2
# shortcut: keep malformed ELF scans bounded; raise if real toolchains exceed this count.
_ELF32_MAX_PROGRAM_HEADERS = 4096
_ELF32_PT_LOAD = 1
_ROLLING_KEY_INCREMENT = 1
_ROLLING_KEY_MULTIPLIER = 7
_X86_64_ARCHITECTURES = frozenset({"x86_64", "x86-64", "x64", "amd64"})
_X86_64_POINTER_REGISTERS = {
    "eax": "rax",
    "ebx": "rbx",
    "ecx": "rcx",
    "edx": "rdx",
    "edi": "rdi",
    "esi": "rsi",
    "ebp": "rbp",
    "esp": "rsp",
}
_SUPPORTED_APPLY_ENCODINGS = frozenset(
    {
        EncodingScheme.PLAIN,
        EncodingScheme.XOR_SINGLE,
        EncodingScheme.XOR_ROLLING,
        EncodingScheme.ADD_SHIFT,
    }
)


def _macho_arm32_is_fixed_preload_without_relocations(binary: Any) -> bool:
    """Accept only fixed-address 32-bit Mach-O preload images with no relocation data."""
    path = getattr(binary, "path", None)
    if path is None:
        return False
    try:
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_MACH0_HEADER_SIZE)
            if len(header) != _MACH0_HEADER_SIZE or header[:4] != _MACH0_MAGIC_32_BYTES:
                return False
            magic, cpu_type, _cpu_subtype, file_type, command_count, command_bytes, _flags = struct.unpack(
                "<7I", header
            )
            if (
                magic != _MACH0_MAGIC_32
                or cpu_type != _MACH0_CPU_TYPE_ARM
                or file_type != _MACH0_FILETYPE_PRELOAD
                or command_count > _MACH0_MAX_LOAD_COMMANDS
                or command_bytes > file_size - _MACH0_HEADER_SIZE
            ):
                return False
            return _macho_arm32_load_commands_have_no_relocations(source, command_count, command_bytes)
    except (AttributeError, OSError, struct.error, ValueError):
        return False


def _elf_arm32_is_fixed_executable_without_relocations(binary: Any) -> bool:
    """Accept only static, fixed-address ARM ELF32 images without relocation tables."""
    path = getattr(binary, "path", None)
    if path is None:
        return False
    try:
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_ELF32_HEADER_SIZE)
            if (
                len(header) != _ELF32_HEADER_SIZE
                or header[:6] != b"\x7fELF\x01\x01"
                or struct.unpack_from("<H", header, 16)[0] != _ELF32_ET_EXEC
                or struct.unpack_from("<H", header, 18)[0] != _ELF32_MACHINE_ARM
            ):
                return False

            phoff = struct.unpack_from("<I", header, 28)[0]
            phentsize, phnum = struct.unpack_from("<HH", header, 42)
            if not _elf32_table_is_bounded(file_size, phoff, phentsize, phnum, _ELF32_PHDR_MIN_SIZE):
                return False
            has_load_segment = _elf32_program_headers_are_static(source, phoff, phentsize, phnum)

            shoff = struct.unpack_from("<I", header, 32)[0]
            shentsize, shnum = struct.unpack_from("<HH", header, 46)
            if not has_load_segment or not _elf32_sections_have_no_relocations(
                source, file_size, shoff, shentsize, shnum
            ):
                return False
        sections = binary.get_sections()
        return isinstance(sections, list) and not any(
            str(section.get("name", "")) in {".ARM.exidx", ".ARM.extab", ".eh_frame", ".eh_frame_hdr"}
            for section in sections
            if isinstance(section, dict)
        )
    except (AttributeError, OSError, struct.error, ValueError):
        return False


def _elf32_table_is_bounded(file_size: int, offset: int, entry_size: int, count: int, minimum: int) -> bool:
    return (
        entry_size >= minimum
        and count > 0
        and count <= _ELF32_MAX_PROGRAM_HEADERS
        and offset <= file_size
        and count * entry_size <= file_size - offset
    )


def _elf32_program_headers_are_static(source: Any, offset: int, entry_size: int, count: int) -> bool:
    has_load_segment = False
    for index in range(count):
        source.seek(offset + index * entry_size)
        program_type_bytes = source.read(_ELF32_WORD_SIZE_BYTES)
        if len(program_type_bytes) != _ELF32_WORD_SIZE_BYTES:
            return False
        program_type = struct.unpack("<I", program_type_bytes)[0]
        if program_type in {_ELF32_PT_DYNAMIC, _ELF32_PT_INTERP, _ELF32_PT_ARM_EXIDX, _ELF32_PT_GNU_EH_FRAME}:
            return False
        has_load_segment |= program_type == _ELF32_PT_LOAD
    return has_load_segment


def _elf32_sections_have_no_relocations(source: Any, file_size: int, offset: int, entry_size: int, count: int) -> bool:
    if not count:
        return offset == 0
    if not _elf32_table_is_bounded(file_size, offset, entry_size, count, _ELF32_SHDR_MIN_SIZE):
        return False
    for index in range(count):
        source.seek(offset + index * entry_size)
        section_header = source.read(_ELF32_SHDR_MIN_SIZE)
        if len(section_header) != _ELF32_SHDR_MIN_SIZE:
            return False
        section_type = struct.unpack_from("<I", section_header, 4)[0]
        section_size = struct.unpack_from("<I", section_header, 20)[0]
        if section_size and section_type in {_ELF32_SHT_REL, _ELF32_SHT_RELA, _ELF32_SHT_RELR, _ELF32_SHT_ARM_EXIDX}:
            return False
    return True


def _macho_arm32_load_commands_have_no_relocations(source: Any, command_count: int, command_bytes: int) -> bool:
    remaining = command_bytes
    found_segment = False
    for _ in range(command_count):
        command_header = source.read(_MACH0_LOAD_COMMAND_HEADER_SIZE)
        if len(command_header) != _MACH0_LOAD_COMMAND_HEADER_SIZE:
            return False
        command, command_size = struct.unpack("<2I", command_header)
        if command_size < _MACH0_LOAD_COMMAND_HEADER_SIZE or command_size > remaining:
            return False
        body = source.read(command_size - _MACH0_LOAD_COMMAND_HEADER_SIZE)
        if len(body) != command_size - _MACH0_LOAD_COMMAND_HEADER_SIZE:
            return False
        command_data = command_header + body
        if not _macho_arm32_command_has_no_relocations(command, command_data, command_size):
            return False
        found_segment |= command == _MACH0_LC_SEGMENT
        remaining -= command_size
    return found_segment and remaining == 0


def _macho_arm32_command_has_no_relocations(command: int, command_data: bytes, command_size: int) -> bool:
    if command == _MACH0_LC_SEGMENT:
        return _macho_arm32_segment_has_no_relocations(command_data, command_size)
    if command == _MACH0_LC_DYSYMTAB:
        if command_size < _MACH0_DYSYMTAB_COMMAND_SIZE:
            return False
        external_count = struct.unpack_from("<I", command_data, 68)[0]
        local_count = struct.unpack_from("<I", command_data, 76)[0]
        return bool(external_count == 0 and local_count == 0)
    return command not in _MACH0_DYNAMIC_LINK_COMMANDS


def _macho_arm32_segment_has_no_relocations(command_data: bytes, command_size: int) -> bool:
    if command_size < _MACH0_SEGMENT_COMMAND_SIZE:
        return False
    section_count = struct.unpack_from("<I", command_data, 48)[0]
    section_table_end = _MACH0_SEGMENT_COMMAND_SIZE + section_count * _MACH0_SECTION_SIZE
    if section_table_end > command_size:
        return False
    for index in range(section_count):
        section_offset = _MACH0_SEGMENT_COMMAND_SIZE + index * _MACH0_SECTION_SIZE
        relocation_count = struct.unpack_from("<I", command_data, section_offset + 52)[0]
        if relocation_count:
            return False
    return True


@dataclass(frozen=True)
class _StringReference:
    """A conservatively supported string construction followed by a transfer."""

    function_address: int
    reference_address: int
    reference_text: str
    register: str
    call_target: int
    continuation: int
    span: int
    transfer_kind: str
    stack_buffer_offset: int = 0
    caller_cleanup_bytes: int = 0


@dataclass(frozen=True)
class _StackBuild:
    """Encoded bytes and deterministic choices shared by provisional and final assembly."""

    original_data: bytes
    encoded_data: bytes
    key: int
    shift: int
    junk_offsets: tuple[int, ...]


@dataclass(frozen=True)
class _PreparedRewrite:
    """Validated stack-string rewrite before cave allocation."""

    string_address: int
    original_string: bytes
    reference: _StringReference
    build: _StackBuild
    provisional: bytes


@dataclass(frozen=True)
class _InstalledPayload:
    """Bytes needed to commit or roll back an allocated cave rewrite."""

    actual: bytes
    original_cave: bytes
    original_site: bytes
    patched_site: bytes


def _instruction_address(instruction: dict[str, Any]) -> int | None:
    address = instruction.get("addr", instruction.get("offset"))
    return address if isinstance(address, int) else None


def _instruction_text(instruction: dict[str, Any]) -> str:
    return str(instruction.get("opcode", instruction.get("disasm", ""))).strip().lower()


def _parse_rip_relative_lea(instruction: dict[str, Any]) -> tuple[str, str] | None:
    text = _instruction_text(instruction)
    match = re.fullmatch(r"lea\s+([a-z][a-z0-9]+)\s*,\s*\[\s*rip(?:\s*[+-].*)?\]", text)
    if match is None:
        return None
    return match.group(1), text


def _parse_string_argument(instruction: dict[str, Any]) -> tuple[str, str] | None:
    """Parse a direct string-pointer argument emitted by common x86-64 compilers."""
    parsed = _parse_rip_relative_lea(instruction)
    if parsed is not None:
        return parsed

    text = _instruction_text(instruction)
    match = re.fullmatch(r"mov\s+([a-z][a-z0-9]+)\s*,\s*(.+)", text)
    if match is None:
        return None
    operand = match.group(2).strip()
    if operand.startswith(("[", "qword [", "dword [")):
        return None
    register = _X86_64_POINTER_REGISTERS.get(match.group(1), match.group(1))
    return register, text


def _direct_call_target(instruction: dict[str, Any]) -> int | None:
    if instruction.get("type") not in {"call", "rcall", "jmp"}:
        return None
    target = instruction.get("jump")
    return target if isinstance(target, int) else None


def _direct_transfer_kind(instruction: dict[str, Any]) -> str | None:
    transfer_kind = instruction.get("type")
    if (
        not isinstance(transfer_kind, str)
        or transfer_kind not in {"call", "rcall", "jmp"}
        or not isinstance(instruction.get("jump"), int)
    ):
        return None
    return transfer_kind


def _is_x86_stack_string_push(instruction: dict[str, Any], string_address: int) -> bool:
    return _instruction_text(instruction).startswith("push ") and instruction.get("val") == string_address


def _is_x86_cdecl_cleanup(instruction: dict[str, Any]) -> bool:
    return bool(re.fullmatch(r"add\s+esp\s*,\s*(?:0x0*4|4)", _instruction_text(instruction)))


def _pe_image_base(binary: Any) -> int | None:
    header = binary.r2.cmdj("iHj")
    header_text = header.get("header", "") if isinstance(header, dict) else ""
    match = re.search(r"ImageBase\s*:\s*0x([0-9a-fA-F]+)", header_text)
    return int(match.group(1), 16) if match else None


def _elf_is_little_endian(binary: Any) -> bool:
    try:
        with binary.path.open("rb") as source:
            header = source.read(_ELF_ENDIAN_HEADER_SIZE)
        return len(header) == _ELF_ENDIAN_HEADER_SIZE and header[:4] == b"\x7fELF" and header[5] == 1
    except (AttributeError, OSError):
        return False


def _elf_x86_32_is_fixed_executable(binary: Any) -> bool:
    """Require an on-disk little-endian i386 ET_EXEC before x86-32 rewriting."""
    try:
        with binary.path.open("rb") as source:
            header = source.read(_ELF32_HEADER_SIZE)
    except (AttributeError, OSError, TypeError, ValueError):
        return False

    if (
        len(header) != _ELF32_HEADER_SIZE
        or header[:4] != b"\x7fELF"
        or header[4] != 1  # ELFCLASS32
        or header[5] != 1  # ELFDATA2LSB
        or header[6] != 1  # EV_CURRENT
    ):
        return False

    return (
        int.from_bytes(header[16:18], "little") == _ELF32_ET_EXEC
        and int.from_bytes(header[18:20], "little") == _ELF32_EM_386
    )


def _macho_i386_is_object(binary: Any) -> bool:
    """Require an on-disk little-endian i386 MH_OBJECT for bounded Mach-O rewriting."""
    try:
        with binary.path.open("rb") as source:
            header = source.read(_MACH0_I386_HEADER_SIZE)
    except (AttributeError, OSError, TypeError, ValueError):
        return False

    return (
        len(header) == _MACH0_I386_HEADER_SIZE
        and header[:4] == _MACH0_MAGIC_32_BYTES
        and int.from_bytes(header[4:8], "little", signed=True) == _MACH0_CPU_TYPE_I386
        and int.from_bytes(header[8:12], "little", signed=True) & 0x00FFFFFF == _MACH0_CPU_SUBTYPE_I386_ALL
        and int.from_bytes(header[12:16], "little") == _MACH0_FILETYPE_OBJECT
    )


def _elf32_load_bias(binary: Any) -> int | None:
    try:
        with binary.path.open("rb") as source:
            ident = source.read(16)
            if ident[:4] != b"\x7fELF" or ident[4] != 1 or ident[5] not in {1, 2}:
                return None
            endian = "<" if ident[5] == 1 else ">"
            source.seek(_ELF32_PHDR_OFFSET_FIELD)
            header = source.read(_ELF32_HEADER_TAIL_SIZE)
            if len(header) != _ELF32_HEADER_TAIL_SIZE:
                return None
            program_offset = struct.unpack_from(f"{endian}I", header)[0]
            program_size = struct.unpack_from(f"{endian}H", header, _ELF32_PHDR_SIZE_FIELD)[0]
            program_count = struct.unpack_from(f"{endian}H", header, _ELF32_PHDR_COUNT_FIELD)[0]
            if program_size < _ELF32_PHDR_MIN_SIZE or not program_count or program_count > _ELF32_MAX_PROGRAM_HEADERS:
                return None
            load_biases = []
            for index in range(program_count):
                source.seek(program_offset + index * program_size)
                program_header = source.read(_ELF32_PHDR_FIELDS_SIZE)
                if len(program_header) != _ELF32_PHDR_FIELDS_SIZE:
                    return None
                segment_type, file_offset, virtual_address = struct.unpack(f"{endian}III", program_header)
                if segment_type == _ELF32_PT_LOAD:
                    load_biases.append(virtual_address - file_offset)
            return min(load_biases) if load_biases else None
    except (AttributeError, OSError, struct.error, ValueError):
        return None


def _find_pe_x86_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    image_base = _pe_image_base(binary)
    if image_base is None:
        return None
    string_virtual_address = string_address + image_base if string_address < image_base else string_address
    return _find_x86_cdecl_string_reference(binary, string_virtual_address)


def _find_x86_cdecl_string_reference(binary: Any, string_virtual_address: int) -> _StringReference | None:
    candidates: list[_StringReference] = []
    for function in binary.get_functions():
        function_address = function.get("addr")
        if not isinstance(function_address, int):
            continue
        instructions = _find_function_instructions(binary, function_address)
        for index, instruction in enumerate(instructions[:-2]):
            if not _is_x86_stack_string_push(instruction, string_virtual_address):
                continue
            call = instructions[index + 1]
            cleanup = instructions[index + 2]
            call_target = _direct_call_target(call)
            call_address = _instruction_address(call)
            call_size = call.get("size")
            cleanup_address = _instruction_address(cleanup)
            cleanup_size = cleanup.get("size")
            if (
                _direct_transfer_kind(call) != "call"
                or call_target is None
                or not isinstance(call_address, int)
                or not isinstance(call_size, int)
                or not _is_x86_cdecl_cleanup(cleanup)
                or not isinstance(cleanup_address, int)
                or not isinstance(cleanup_size, int)
            ):
                continue
            continuation = call_address + call_size
            candidates.append(
                _StringReference(
                    function_address,
                    call_address,
                    _instruction_text(call),
                    "eax",
                    call_target,
                    continuation,
                    call_size,
                    "call",
                    caller_cleanup_bytes=4,
                )
            )
    return candidates[0] if len(candidates) == 1 else None


def _find_function_instructions(binary: Any, function_address: int) -> list[dict[str, Any]]:
    return [
        instruction
        for instruction in binary.get_function_disasm(function_address)
        if _instruction_address(instruction) is not None
    ]


def _find_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    arch_info = binary.get_arch_info()
    binary_format = str(arch_info.get("format", "")).lower()
    architecture = str(arch_info.get("arch", "")).lower()
    is_pe_armnt_thumb = (
        binary_format == "pe32"
        and architecture == "arm"
        and arch_info.get("bits") == _THUMB_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
        and (read_pe_header(binary.path) or {}).get("machine") == _ARMNT_MACHINE
    )
    if is_pe_armnt_thumb:
        return _find_pe_armnt_thumb_string_reference(binary, string_address)
    is_macho_arm32_a32 = (
        binary_format == "mach0"
        and architecture == "arm"
        and arch_info.get("bits") == _ARM32_BITS
        and str(arch_info.get("endian", "")).lower() == "little"
        and str(arch_info.get("machine", "")).lower() == "v7"
        and _macho_arm32_is_fixed_preload_without_relocations(binary)
    )
    if is_macho_arm32_a32:
        return _find_macho_arm32_a32_string_reference(binary, string_address)
    is_elf_arm32_a32 = (
        binary_format.startswith("elf")
        and architecture == "arm"
        and arch_info.get("bits") == _ARM32_BITS
        and _elf_is_little_endian(binary)
        and _elf_arm32_is_fixed_executable_without_relocations(binary)
    )
    if is_elf_arm32_a32:
        return _find_elf_arm32_a32_string_reference(binary, string_address)
    is_arm64 = (
        (binary_format.startswith("elf") or binary_format in {"pe32+", "mach064"})
        and architecture in {"arm", "arm64", "aarch64"}
        and arch_info.get("bits") == _ARM64_BITS
        and (binary_format != "mach064" or str(arch_info.get("endian", "")).lower() == "little")
    )
    if is_arm64:
        return _find_arm64_string_reference(binary, string_address)
    return _find_x86_string_reference(binary, string_address, binary_format, architecture, arch_info.get("bits"))


def _find_pe_armnt_thumb_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    image_base = _pe_image_base(binary)
    if image_base is None:
        return None
    candidates: list[_StringReference] = []
    functions = binary.get_functions()
    for function in functions:
        function_address = function.get("addr")
        if not isinstance(function_address, int):
            continue
        instructions = _find_function_instructions(binary, function_address)
        for index, instruction in enumerate(instructions[:-1]):
            literal_address = _thumb_literal_pointer_address(instruction)
            if literal_address is None:
                continue
            pointer = binary.read_bytes(literal_address, _ARM32_WORD_SIZE_BYTES)
            if len(pointer) != _ARM32_WORD_SIZE_BYTES or int.from_bytes(pointer, "little") != (
                string_address if string_address >= image_base else image_base + string_address
            ):
                continue
            reference_address = _instruction_address(instruction)
            call = instructions[index + 1]
            call_address = _instruction_address(call)
            call_target = _direct_call_target(call)
            call_size = call.get("size")
            if (
                reference_address is None
                or call_address != reference_address + _THUMB_LITERAL_INSTRUCTION_SIZE_BYTES
                or call_size != _THUMB_BRANCH_INSTRUCTION_SIZE_BYTES
                or _direct_transfer_kind(call) != "call"
                or call_target is None
                or not _arm32_direct_call_has_no_stack_arguments(binary, call_target)
            ):
                continue
            candidates.append(
                _StringReference(
                    function_address,
                    reference_address,
                    _instruction_text(instruction),
                    "r0",
                    call_target,
                    call_address + _THUMB_BRANCH_INSTRUCTION_SIZE_BYTES,
                    call_address + _THUMB_BRANCH_INSTRUCTION_SIZE_BYTES - reference_address,
                    "call",
                )
            )
    return candidates[0] if len(candidates) == 1 else None


def _thumb_literal_pointer_address(instruction: dict[str, Any]) -> int | None:
    text = _instruction_text(instruction)
    if (
        instruction.get("type") != "load"
        or instruction.get("size") != _THUMB_LITERAL_INSTRUCTION_SIZE_BYTES
        or instruction.get("refptr") != _ARM32_WORD_SIZE_BYTES
        or re.fullmatch(r"ldr\s+r0\s*,\s*\[\s*pc\s*,\s*(?:#?)(?:0x[0-9a-f]+|[0-9]+)\s*\]", text) is None
    ):
        return None
    pointer = instruction.get("ptr")
    return pointer if isinstance(pointer, int) else None


def _arm32_direct_call_has_no_stack_arguments(  # noqa: PLR0911
    binary: Any,
    call_target: int,
    *,
    require_lr_neutral: bool = False,
) -> bool:
    function = next(
        (item for item in binary.get_functions() if item.get("addr") == call_target),
        None,
    )
    argument_count = function.get("nargs") if function is not None else None
    if not isinstance(argument_count, int) or not 1 <= argument_count <= _ARM32_REGISTER_ARGUMENTS:
        return False
    if not require_lr_neutral:
        return True
    if function is None:
        return False
    start = function.get("addr")
    size = function.get("size")
    instructions = _find_function_instructions(binary, call_target)
    if not isinstance(start, int) or not isinstance(size, int) or size <= 0 or not instructions:
        return False
    cursor = start
    for instruction in instructions:
        address = _instruction_address(instruction)
        text = _instruction_text(instruction).lower()
        if address != cursor or instruction.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES:
            return False
        cursor += _ARM32_INSTRUCTION_SIZE_BYTES
        if re.search(r"\b(?:lr|r14)\b", text) is None:
            continue
        operands = text.split(maxsplit=1)
        if len(operands) != _INSTRUCTION_MNEMONIC_AND_OPERANDS:
            return False
        mnemonic, arguments = operands
        is_return = mnemonic.startswith("bx") and arguments.strip() in {"lr", "r14"}
        if not is_return:
            return False
    return cursor == start + size


def _find_macho_arm32_a32_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    candidates: list[_StringReference] = []
    for function in binary.get_functions():
        function_address = function.get("addr")
        if not isinstance(function_address, int):
            continue
        instructions = _find_function_instructions(binary, function_address)
        for index, instruction in enumerate(instructions[:-1]):
            literal_address = _arm32_literal_pointer_address(instruction)
            if literal_address is None:
                continue
            pointer = binary.read_bytes(literal_address, _ARM32_WORD_SIZE_BYTES)
            if len(pointer) != _ARM32_WORD_SIZE_BYTES or int.from_bytes(pointer, "little") != string_address:
                continue
            reference_address = _instruction_address(instruction)
            call = instructions[index + 1]
            call_address = _instruction_address(call)
            call_target = _direct_call_target(call)
            if (
                reference_address is None
                or reference_address % _ARM32_INSTRUCTION_SIZE_BYTES != 0
                or call_address != reference_address + _ARM32_INSTRUCTION_SIZE_BYTES
                or call_address % _ARM32_INSTRUCTION_SIZE_BYTES != 0
                or call.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES
                or _direct_transfer_kind(call) != "call"
                or not _is_a32_direct_bl(call)
                or call_target is None
                or not _arm32_direct_call_has_no_stack_arguments(binary, call_target, require_lr_neutral=True)
            ):
                continue
            candidates.append(
                _StringReference(
                    function_address,
                    reference_address,
                    _instruction_text(instruction),
                    "r0_a32",
                    call_target,
                    call_address + _ARM32_INSTRUCTION_SIZE_BYTES,
                    call_address + _ARM32_INSTRUCTION_SIZE_BYTES - reference_address,
                    "call",
                )
            )
    return candidates[0] if len(candidates) == 1 else None


def _find_elf_arm32_a32_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    load_bias = _elf32_load_bias(binary)
    if load_bias is None:
        return None
    target_address = string_address if string_address >= load_bias else string_address + load_bias
    candidates: list[_StringReference] = []
    for function in binary.get_functions():
        function_address = function.get("addr")
        if not isinstance(function_address, int):
            continue
        instructions = _find_function_instructions(binary, function_address)
        for index, instruction in enumerate(instructions[:-1]):
            literal_address = _arm32_literal_pointer_address(instruction)
            if literal_address is None:
                continue
            pointer = binary.read_bytes(literal_address, _ARM32_WORD_SIZE_BYTES)
            if len(pointer) != _ARM32_WORD_SIZE_BYTES or int.from_bytes(pointer, "little") != target_address:
                continue
            reference_address = _instruction_address(instruction)
            call = instructions[index + 1]
            call_address = _instruction_address(call)
            call_target = _direct_call_target(call)
            if (
                reference_address is None
                or reference_address % _ARM32_INSTRUCTION_SIZE_BYTES != 0
                or call_address != reference_address + _ARM32_INSTRUCTION_SIZE_BYTES
                or call_address % _ARM32_INSTRUCTION_SIZE_BYTES != 0
                or call.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES
                or _direct_transfer_kind(call) != "call"
                or not _is_a32_direct_bl(call)
                or call_target is None
                or not _arm32_direct_call_has_no_stack_arguments(binary, call_target, require_lr_neutral=True)
            ):
                continue
            candidates.append(
                _StringReference(
                    function_address,
                    reference_address,
                    _instruction_text(instruction),
                    "r0_a32",
                    call_target,
                    call_address + _ARM32_INSTRUCTION_SIZE_BYTES,
                    call_address + _ARM32_INSTRUCTION_SIZE_BYTES - reference_address,
                    "call",
                )
            )
    return candidates[0] if len(candidates) == 1 else None


def _arm32_literal_pointer_address(instruction: dict[str, Any]) -> int | None:
    text = _instruction_text(instruction)
    raw_bytes = instruction.get("bytes")
    try:
        instruction_bytes = bytes.fromhex(raw_bytes) if isinstance(raw_bytes, str) else b""
    except ValueError:
        return None
    if (
        instruction.get("type") != "load"
        or instruction.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES
        or instruction.get("refptr") != _ARM32_WORD_SIZE_BYTES
        or len(instruction_bytes) != _ARM32_INSTRUCTION_SIZE_BYTES
        or int.from_bytes(instruction_bytes, "little") & _ARM32_LITERAL_LDR_MASK != _ARM32_LITERAL_LDR_OPCODE
        or re.fullmatch(r"ldr\s+r0\s*,\s*\[\s*pc\s*,\s*(?:#?)(?:0x[0-9a-f]+|[0-9]+)\s*\]", text) is None
    ):
        return None
    pointer = instruction.get("ptr")
    return pointer if isinstance(pointer, int) else None


def _is_a32_direct_bl(instruction: dict[str, Any]) -> bool:
    raw_bytes = instruction.get("bytes")
    try:
        instruction_bytes = bytes.fromhex(raw_bytes) if isinstance(raw_bytes, str) else b""
    except ValueError:
        return False
    return (
        len(instruction_bytes) == _ARM32_INSTRUCTION_SIZE_BYTES
        and int.from_bytes(instruction_bytes, "little") & _ARM32_BL_MASK == _ARM32_BL_OPCODE
    )


def _arm32_register_list_size(register_list: str) -> int | None:
    register_count = 0
    for register in register_list.split(","):
        value = register.strip()
        range_match = re.fullmatch(r"r(\d+)-r(\d+)", value)
        if range_match is not None:
            start, end = (int(part) for part in range_match.groups())
            if not 0 <= start <= end <= _ARM32_MAX_GENERAL_REGISTER:
                return None
            register_count += end - start + 1
        elif re.fullmatch(r"(?:r(?:[0-9]|1[0-2])|sp|lr|pc)", value) is not None:
            register_count += 1
        else:
            return None
    return register_count * _ARM32_WORD_SIZE_BYTES


def _find_x86_string_reference(
    binary: Any, string_address: int, binary_format: str, architecture: str, bits: Any
) -> _StringReference | None:
    if architecture == "x86" and bits == _X86_32_BITS and binary_format == "pe32":
        return _find_pe_x86_string_reference(binary, string_address)
    if architecture == "x86" and bits == _X86_32_BITS and (binary_format.startswith("elf") or binary_format == "mach0"):
        load_bias = _elf32_load_bias(binary) if binary_format.startswith("elf") else 0
        if load_bias is None:
            return None
        string_virtual_address = string_address if string_address >= load_bias else string_address + load_bias
        return _find_x86_cdecl_string_reference(binary, string_virtual_address)

    references = binary.get_xrefs_to(string_address)
    reference = references[0] if len(references) == 1 else {}
    reference_address = reference.get("from")
    function_address = reference.get("fcn_addr")
    if not isinstance(reference_address, int):
        return None
    function_addresses = (
        [function_address]
        if isinstance(function_address, int)
        else [int(function.get("addr")) for function in binary.get_functions() if isinstance(function.get("addr"), int)]
    )
    for candidate_address in function_addresses:
        instructions = _find_function_instructions(binary, candidate_address)
        for index, instruction in enumerate(instructions[:-1]):
            if _instruction_address(instruction) != reference_address:
                continue
            parsed = _parse_string_argument(instruction)
            call = instructions[index + 1]
            call_target = _direct_call_target(call)
            transfer_kind = _direct_transfer_kind(call)
            call_address = _instruction_address(call)
            call_size = call.get("size")
            if (
                parsed is None
                or call_target is None
                or transfer_kind is None
                or not isinstance(call_address, int)
                or not isinstance(call_size, int)
            ):
                continue
            if transfer_kind == "jmp" and index + 2 != len(instructions):
                continue
            return _StringReference(
                candidate_address,
                reference_address,
                parsed[1],
                parsed[0],
                call_target,
                call_address + call_size,
                call_address + call_size - reference_address,
                transfer_kind,
                32 if str(binary.get_arch_info().get("format", "")).lower().startswith("pe") else 0,
            )
    return None


def _find_arm64_string_reference(binary: Any, string_address: int) -> _StringReference | None:
    references = binary.get_xrefs_to(string_address)
    candidates: dict[tuple[int, int, int], _StringReference] = {}
    instruction_cache: dict[int, list[dict[str, Any]]] = {}
    for reference in references:
        reference_address = reference.get("from")
        function_address = reference.get("fcn_addr")
        if not isinstance(reference_address, int) or not isinstance(function_address, int):
            continue
        if function_address not in instruction_cache:
            instruction_cache[function_address] = _find_function_instructions(binary, function_address)
        instructions = instruction_cache[function_address]
        candidate: _StringReference | None = None
        for index, instruction in enumerate(instructions):
            if _instruction_address(instruction) != reference_address:
                continue
            setup = _arm64_string_setup_indices(instructions, index)
            if setup is None:
                break
            site_index, setup_index = setup
            argument_setup = instructions[setup_index]
            call = instructions[setup_index + 1]
            call_target = _direct_call_target(call)
            call_address = _instruction_address(call)
            site_instruction = instructions[site_index]
            site_address = _instruction_address(site_instruction)
            setup_address = _instruction_address(argument_setup)
            if (
                _direct_transfer_kind(call) != "call"
                or call_target is None
                or call_address is None
                or site_address is None
                or setup_address is None
                or site_instruction.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or argument_setup.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or call.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or setup_address != site_address + (_ARM64_INSTRUCTION_SIZE_BYTES if site_index != setup_index else 0)
                or call_address != setup_address + _ARM64_INSTRUCTION_SIZE_BYTES
            ):
                break
            candidate = _StringReference(
                function_address,
                site_address,
                _instruction_text(instructions[site_index]),
                "x0",
                call_target,
                call_address + _ARM64_INSTRUCTION_SIZE_BYTES,
                call_address + _ARM64_INSTRUCTION_SIZE_BYTES - site_address,
                "call",
            )
            break
        if candidate is None:
            continue
        key = (function_address, candidate.reference_address, candidate.call_target)
        candidates[key] = candidate
    if len(candidates) == 1:
        return next(iter(candidates.values()))
    if candidates:
        return None
    if str(binary.get_arch_info().get("format", "")).lower() == "mach064":
        return _find_macho_arm64_string_reference_without_xrefs(binary, string_address)
    return None


def _arm64_string_setup_indices(instructions: list[dict[str, Any]], index: int) -> tuple[int, int] | None:
    text = _instruction_text(instructions[index])
    add_pattern = r"add\s+x0\s*,\s*x0\s*,\s*#?(?:0x[0-9a-f]+|[0-9]+)"
    if re.fullmatch(r"adr\s+x0\s*,.*", text):
        site_index = setup_index = index
    elif re.fullmatch(r"adrp\s+x0\s*,.*", text):
        site_index, setup_index = index, index + 1
    elif re.fullmatch(add_pattern, text):
        if index == 0 or not re.fullmatch(r"adrp\s+x0\s*,.*", _instruction_text(instructions[index - 1])):
            return None
        site_index, setup_index = index - 1, index
    else:
        return None
    if setup_index + 1 >= len(instructions):
        return None
    if text.startswith("adrp") and not re.fullmatch(add_pattern, _instruction_text(instructions[setup_index])):
        return None
    return site_index, setup_index


def _macho_arm64_image_base(binary: Any) -> int | None:  # noqa: PLR0911
    """Read the preferred __TEXT base for bounded Mach-O address normalization."""
    try:
        path = binary.path
        file_size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(_MACH0_HEADER_SIZE_64)
            if len(header) != _MACH0_HEADER_SIZE_64 or header[:4] != _MACH0_MAGIC_64_BYTES:
                return None
            command_count, command_bytes = struct.unpack_from("<II", header, 16)
            if (
                command_count > _MACH0_MAX_LOAD_COMMANDS
                or command_bytes > file_size - _MACH0_HEADER_SIZE_64
                or command_count * _MACH0_LOAD_COMMAND_HEADER_SIZE > command_bytes
            ):
                return None
            remaining = command_bytes
            for _ in range(command_count):
                command_header = source.read(_MACH0_LOAD_COMMAND_HEADER_SIZE)
                if len(command_header) != _MACH0_LOAD_COMMAND_HEADER_SIZE:
                    return None
                command, command_size = struct.unpack("<II", command_header)
                if command_size < _MACH0_LOAD_COMMAND_HEADER_SIZE or command_size > remaining:
                    return None
                body = source.read(command_size - _MACH0_LOAD_COMMAND_HEADER_SIZE)
                if len(body) != command_size - _MACH0_LOAD_COMMAND_HEADER_SIZE:
                    return None
                if command == _MACH0_LC_SEGMENT_64:
                    if command_size < _MACH0_SEGMENT_64_COMMAND_SIZE:
                        return None
                    segment_name, vmaddr, _vmsize, file_offset = struct.unpack_from("<16sQQQ", body)
                    if segment_name.split(b"\0", 1)[0] == b"__TEXT":
                        return vmaddr - file_offset if vmaddr >= file_offset else None
                remaining -= command_size
    except (AttributeError, OSError, struct.error, ValueError):
        return None
    return None


def _macho_section_file_offset(section: dict[str, Any], address: int, image_base: int) -> int | None:
    try:
        start = int(section["vaddr"])
        file_offset = int(section["paddr"])
        size = int(section["size"])
    except (KeyError, TypeError, ValueError):
        return None
    for domain_start in {start, file_offset, image_base + file_offset}:
        if domain_start <= address < domain_start + size:
            return file_offset + address - domain_start
    return None


def _macho_arm64_reference_target(instructions: list[dict[str, Any]], site_index: int, setup_index: int) -> int | None:
    site = instructions[site_index]
    target = site.get("ptr")
    if not isinstance(target, int):
        return None
    if site_index == setup_index:
        return target
    immediate_match = re.fullmatch(
        r"add\s+x0\s*,\s*x0\s*,\s*#?(0x[0-9a-f]+|[0-9]+)",
        _instruction_text(instructions[setup_index]),
    )
    if immediate_match is None:
        return None
    return target + int(immediate_match.group(1), 0)


def _find_macho_arm64_string_reference_without_xrefs(  # noqa: PLR0912
    binary: Any, string_address: int
) -> _StringReference | None:
    """Verify AArch64 string references from instruction bytes when radare2 omits xrefs."""
    try:
        sections: Any = binary.r2.cmdj("iSj") or []
    except Exception:
        return None
    if not isinstance(sections, list):
        return None
    text_section = next((item for item in sections if str(item.get("name", "")).endswith(".__text")), None)
    string_section = next((item for item in sections if str(item.get("name", "")).endswith(".__cstring")), None)
    if text_section is None or string_section is None:
        return None
    image_base = _macho_arm64_image_base(binary)
    if image_base is None:
        return None
    string_file_offset = _macho_section_file_offset(string_section, string_address, image_base)
    if string_file_offset is None:
        return None

    candidates: dict[tuple[int, int, int], _StringReference] = {}
    unsupported_reference = False
    for function in binary.get_functions():
        function_address = function.get("addr")
        if not isinstance(function_address, int):
            continue
        function_instructions = _find_function_instructions(binary, function_address)
        seen_sites: set[int] = set()
        for index in range(len(function_instructions)):
            setup = _arm64_string_setup_indices(function_instructions, index)
            if setup is None:
                continue
            site_index, setup_index = setup
            site_instruction = function_instructions[site_index]
            site_address = _instruction_address(site_instruction)
            if site_address is None or site_address in seen_sites:
                continue
            seen_sites.add(site_address)
            reference_target = _macho_arm64_reference_target(function_instructions, site_index, setup_index)
            if reference_target is None:
                continue
            target_file_offset = _macho_section_file_offset(string_section, reference_target, image_base)
            if target_file_offset != string_file_offset:
                continue
            call = function_instructions[setup_index + 1]
            call_address = _instruction_address(call)
            call_target = _direct_call_target(call)
            if (
                _macho_section_file_offset(text_section, site_address, image_base) is None
                or _direct_transfer_kind(call) != "call"
                or call_target is None
                or call_address is None
                or site_instruction.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or function_instructions[setup_index].get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or call.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
            ):
                unsupported_reference = True
                continue
            candidate = _StringReference(
                function_address,
                site_address,
                _instruction_text(site_instruction),
                "x0",
                call_target,
                call_address + _ARM64_INSTRUCTION_SIZE_BYTES,
                call_address + _ARM64_INSTRUCTION_SIZE_BYTES - site_address,
                "call",
            )
            candidates[(function_address, site_address, call_target)] = candidate
    return next(iter(candidates.values())) if len(candidates) == 1 and not unsupported_reference else None


def _encoded_data(data: bytes, encoding: str, key: int, shift: int) -> bytes | None:
    if encoding == EncodingScheme.PLAIN:
        return data
    if encoding == EncodingScheme.XOR_SINGLE:
        return xor_bytes(data, key)
    if encoding == EncodingScheme.XOR_ROLLING:
        return xor_rolling(data, key)[0]
    if encoding == EncodingScheme.ADD_SHIFT:
        return add_shift_encode(data, shift)
    return None


def _stack_allocation_size(data_length: int) -> int:
    return ((data_length + 15) // 16) * 16


def _relative_jump(from_address: int, to_address: int) -> bytes | None:
    offset = to_address - (from_address + _RELATIVE_JUMP_SIZE)
    if not _SIGNED_32_MIN <= offset <= _SIGNED_32_MAX:
        return None
    return b"\xe9" + struct.pack("<i", offset)


def _relative_call(from_address: int, to_address: int) -> bytes | None:
    offset = to_address - (from_address + _RELATIVE_JUMP_SIZE)
    if not _SIGNED_32_MIN <= offset <= _SIGNED_32_MAX:
        return None
    return b"\xe8" + struct.pack("<i", offset)


def _arm64_branch(from_address: int, to_address: int, *, link: bool = False) -> bytes | None:
    offset = to_address - from_address
    if offset % 4:
        return None
    immediate = offset // 4
    if not -(1 << 25) <= immediate < (1 << 25):
        return None
    opcode = 0x94000000 if link else 0x14000000
    return struct.pack("<I", opcode | (immediate & 0x03FFFFFF))


def _affected_instruction_mnemonics(reference: _StringReference, encoding: str) -> list[str]:
    """Describe source and generated instructions recorded by the rewrite."""
    if reference.register in {"r0", "r0_a32"}:
        mnemonics = {
            reference.reference_text.split(maxsplit=1)[0],
            "push",
            "sub",
            "mov",
            "strb",
            "bl",
            "add",
            "ldr",
            "b",
        }
        if encoding == EncodingScheme.XOR_SINGLE:
            mnemonics.add("eor")
        return sorted(mnemonics)
    if reference.register == "x0":
        mnemonics = {
            reference.reference_text.split(maxsplit=1)[0],
            "sub",
            "mov",
            "strb",
            "str",
            "bl",
            "ldr",
            "add",
            "b",
        }
        if encoding == EncodingScheme.XOR_SINGLE:
            mnemonics.add("eor")
        return sorted(mnemonics)
    source_mnemonic = reference.reference_text.split(maxsplit=1)[0]
    mnemonics = {source_mnemonic, "sub", "mov", "lea", "call", "add"}
    if encoding in {EncodingScheme.XOR_SINGLE, EncodingScheme.XOR_ROLLING}:
        mnemonics.add("xor")
    elif encoding == EncodingScheme.ADD_SHIFT:
        mnemonics.add("sub")
    mnemonics.add("ret" if reference.transfer_kind == "jmp" or reference.caller_cleanup_bytes else "jmp")
    return sorted(mnemonic for mnemonic in mnemonics if mnemonic)


class StackStringsPass(MutationPass):
    """
    Mutation pass that transforms static strings into stack-built strings.

    Finds string literals in the binary and replaces them with
    dynamically constructed strings on the stack, making them harder
    to detect statically.

    Config options:
        - probability: Probability of transforming each string (default: 0.5)
        - min_length: Minimum string length to transform (default: 4)
        - max_length: Maximum string length to transform (default: 256)
        - encoding: Encoding scheme ("plain", "xor_single", "xor_rolling", "add_shift")
        - interleave_junk: Add junk instructions between movs (default: True)
        - junk_probability: Probability of junk instruction per mov (default: 0.2)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="StackStrings", config=config)
        self.probability = self.config.get("probability", 0.5)
        self.min_length = self.config.get("min_length", 4)
        self.max_length = self.config.get("max_length", 256)
        self.encoding = self.config.get("encoding", EncodingScheme.XOR_SINGLE)
        self.interleave_junk = self.config.get("interleave_junk", True)
        self.junk_probability = self.config.get("junk_probability", 0.2)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural",),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("Mach-O", "x86_64"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("ELF", "x86"),
                ("Mach-O", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "arm"),
                ("Mach-O", "arm64"),
            ),
            notes=(
                "rewrites unique RIP-relative call arguments on ELF, Mach-O, and PE x86-64",
                "supports ELF and PE x86 direct cdecl push/call references with caller stack cleanup",
                "ELF x86-32 requires a little-endian i386 ET_EXEC; Mach-O i386 requires a little-endian i386 MH_OBJECT",
                "supports plain and bytewise encoded stack construction",
                "ELF AArch64 support is limited to direct x0 ADRP/ADD/BL references",
                "ELF ARM32 support is limited to fixed, relocation-free little-endian A32 literal-pool r0/BL "
                "references; fully decoded direct callees may use incoming LR only as a direct return target, "
                "may not copy/save it, and files may not contain unwind data",
                "PE AArch64 support requires a little-endian PE32+ ARM64 image and a direct x0 call reference",
                "PE ARMNT Thumb support requires a unique PC-literal r0 reference, direct BL, and no stack arguments",
                "Mach-O ARM32 accepts only fixed, relocation-free MH_PRELOAD ARMv7 A32 literal-pool r0/BL references",
                "Mach-O AArch64 support requires little-endian 64-bit and one direct x0 ADR/ADRP-ADD call reference",
                "rejects unsupported references without changing bytes",
            ),
        )

    def _find_strings_in_section(self, binary: Any, section: dict[str, Any]) -> list[dict[str, Any]]:
        """Find strings in a binary section."""
        strings: list[dict[str, Any]] = []
        addr = section.get("vaddr", section.get("addr", 0))
        size = section.get("size", 0)

        section_name = str(section.get("name", ""))
        is_string_section = section_name.startswith((".rodata", ".rdata", ".data.rel.ro")) or section_name.endswith(
            ".__cstring"
        )
        if size == 0 or not is_string_section:
            return strings

        try:
            data = binary.read_bytes(addr, size)
            found = find_printable_strings(data, self.min_length)

            for offset, raw_string_data in found:
                first_printable = next(
                    (
                        index
                        for index, byte in enumerate(raw_string_data)
                        if _ASCII_SPACE <= byte <= _PRINTABLE_ASCII_MAX
                    ),
                    None,
                )
                if first_printable is None:
                    continue
                string_data = raw_string_data[first_printable:].split(b"\x00", 1)[0]
                if len(string_data) > self.max_length:
                    continue
                if len(string_data) < self.min_length:
                    continue

                strings.append(
                    {
                        "address": addr + offset + first_printable,
                        "size": len(string_data),
                        "data": string_data,
                        "section": section.get("name", "unknown"),
                        "preview": string_data[:50].decode("utf-8", errors="replace"),
                    }
                )
        except Exception as e:
            logger.debug(f"Failed to read section {section.get('name')}: {e}")

        return strings

    def _generate_stack_string_asm(self, string_data: bytes, arch: str = "x64") -> tuple[str, list[str]]:
        """Generate assembly for stack string construction."""
        xor_key = random.randint(0x10, 0xEF)
        add_shift = random.randint(1, 50)

        generator = generate_stack_string_x64 if arch == "x64" else generate_stack_string_x86

        return generator(
            string_data,
            StackStringOptions(
                encoding=self.encoding,
                xor_key=xor_key,
                add_shift=add_shift,
                interleave_junk=self.interleave_junk,
                junk_probability=self.junk_probability,
            ),
        )

    @staticmethod
    def _supports_apply_target(binary: Any) -> bool:
        arch_info = binary.get_arch_info()
        binary_format = str(arch_info.get("format", "")).lower()
        architecture = str(arch_info.get("arch", "")).lower()
        bits = arch_info.get("bits")
        x86_64 = architecture in _X86_64_ARCHITECTURES or (architecture == "x86" and bits == _X86_64_BITS)
        elf_x86 = (
            binary_format.startswith("elf")
            and architecture == "x86"
            and bits == _X86_32_BITS
            and _elf_x86_32_is_fixed_executable(binary)
        )
        pe_x86 = binary_format == "pe32" and architecture == "x86" and bits == _X86_32_BITS
        macho_x86 = (
            binary_format == "mach0"
            and architecture == "x86"
            and bits == _X86_32_BITS
            and _macho_i386_is_object(binary)
        )
        x86_64_target = (binary_format.startswith(("elf", "pe")) or binary_format == "mach064") and x86_64
        elf_arm64 = (
            binary_format.startswith("elf")
            and architecture in {"arm", "arm64", "aarch64"}
            and bits == _ARM64_BITS
            and _elf_is_little_endian(binary)
        )
        elf_arm32_a32 = (
            binary_format.startswith("elf")
            and architecture == "arm"
            and bits == _ARM32_BITS
            and _elf_is_little_endian(binary)
            and _elf_arm32_is_fixed_executable_without_relocations(binary)
        )
        pe_arm64 = (
            binary_format == "pe32+"
            and architecture in {"arm", "arm64", "aarch64"}
            and bits == _ARM64_BITS
            and str(arch_info.get("machine", "")).upper() in {"ARM64", "AA64"}
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        pe_armnt_thumb = (
            binary_format == "pe32"
            and architecture == "arm"
            and bits == _THUMB_BITS
            and str(arch_info.get("endian", "")).lower() == "little"
            and (read_pe_header(binary.path) or {}).get("machine") == _ARMNT_MACHINE
        )
        macho_arm32_a32 = (
            binary_format == "mach0"
            and architecture == "arm"
            and bits == _ARM32_BITS
            and str(arch_info.get("endian", "")).lower() == "little"
            and str(arch_info.get("machine", "")).lower() == "v7"
            and _macho_arm32_is_fixed_preload_without_relocations(binary)
        )
        macho_arm64 = (
            binary_format == "mach064"
            and architecture in {"arm", "arm64", "aarch64"}
            and bits == _ARM64_BITS
            and str(arch_info.get("endian", "")).lower() == "little"
        )
        return (
            x86_64_target
            or elf_x86
            or pe_x86
            or macho_x86
            or elf_arm64
            or elf_arm32_a32
            or pe_arm64
            or pe_armnt_thumb
            or macho_arm32_a32
            or macho_arm64
        )

    @staticmethod
    def _has_safe_stack_layout(binary: Any, reference: _StringReference) -> bool:
        """Reject callers whose stack layout cannot be preserved around the call."""
        if reference.caller_cleanup_bytes:
            return True
        for instruction in _find_function_instructions(binary, reference.function_address):
            address = _instruction_address(instruction)
            if address is None or address >= reference.reference_address:
                break
            text = _instruction_text(instruction)
            mnemonic = text.split(maxsplit=1)[0] if text else ""
            if mnemonic in {"push", "pop", "leave"} or "[rsp" in text:
                return False
        return True

    @staticmethod
    def _has_safe_arm32_stack_layout(binary: Any, reference: _StringReference) -> bool:
        for instruction in _find_function_instructions(binary, reference.function_address):
            address = _instruction_address(instruction)
            if address is None or address >= reference.reference_address:
                break
            text = _instruction_text(instruction).lower()
            if re.search(r"\bsp\b", text) is not None:
                return False
            if text.startswith(("push ", "pop ")):
                match = re.fullmatch(r"(?:push|pop)\s+\{([^}]+)\}", text)
                size = _arm32_register_list_size(match.group(1)) if match is not None else None
                if size is None or size % _ARM32_STACK_ALIGNMENT:
                    return False
        return True

    def _x86_cdecl_stack_stub_instructions(
        self,
        build: _StackBuild,
        reference: _StringReference,
    ) -> list[str]:
        string_data = build.original_data
        encoded_data = build.encoded_data
        allocation = _stack_allocation_size(len(string_data))
        instructions = [f"sub esp, {allocation}"]
        instructions.extend(f"mov byte [esp+{index}], 0x{byte:02x}" for index, byte in enumerate(encoded_data))
        if self.encoding == EncodingScheme.XOR_SINGLE:
            instructions.extend(f"xor byte [esp+{index}], 0x{build.key:02x}" for index in range(len(encoded_data)))
        elif self.encoding == EncodingScheme.XOR_ROLLING:
            rolling_key = build.key
            for index in range(len(encoded_data)):
                instructions.append(f"xor byte [esp+{index}], 0x{rolling_key:02x}")
                if index + 1 < len(encoded_data):
                    rolling_key = (rolling_key * _ROLLING_KEY_MULTIPLIER + _ROLLING_KEY_INCREMENT) & _BYTE_MASK
        elif self.encoding == EncodingScheme.ADD_SHIFT:
            instructions.extend(f"sub byte [esp+{index}], {build.shift}" for index in range(len(encoded_data)))
        instructions.extend(
            (
                "lea eax, [esp]",
                "push eax",
                f"call 0x{reference.call_target:x}",
                f"add esp, {allocation + reference.caller_cleanup_bytes}",
                "ret",
            )
        )
        return instructions

    def _stack_stub_instructions(
        self,
        build: _StackBuild,
        reference: _StringReference,
    ) -> list[str]:
        if reference.register == "x0":
            return self._arm64_stack_stub_instructions(build, reference)
        if reference.register == "r0":
            return self._thumb_stack_stub_instructions(build, reference)
        if reference.register == "r0_a32":
            return self._arm32_stack_stub_instructions(build, reference)
        string_data = build.original_data
        encoded_data = build.encoded_data
        if reference.caller_cleanup_bytes:
            return self._x86_cdecl_stack_stub_instructions(build, reference)
        allocation = _stack_allocation_size(len(string_data) + reference.stack_buffer_offset)
        if reference.transfer_kind == "jmp":
            # A tail-jump site inherits the function-entry stack alignment
            # (rsp % 16 == 8 on SysV x86-64), while this bridge uses call.
            # Shift by eight so the nested call restores the callee-entry ABI.
            allocation += 8
        instructions = [f"sub rsp, {allocation}"]
        for index, byte in enumerate(encoded_data):
            stack_offset = reference.stack_buffer_offset + index
            instructions.append(f"mov byte [rsp+{stack_offset}], 0x{byte:02x}")
            if index in build.junk_offsets:
                instructions.append("nop")
        if self.encoding == EncodingScheme.XOR_SINGLE:
            instructions.extend(
                f"xor byte [rsp+{reference.stack_buffer_offset + index}], 0x{build.key:02x}"
                for index in range(len(encoded_data))
            )
        elif self.encoding == EncodingScheme.XOR_ROLLING:
            rolling_key = build.key
            for index in range(len(encoded_data)):
                instructions.append(f"xor byte [rsp+{reference.stack_buffer_offset + index}], 0x{rolling_key:02x}")
                if index + 1 < len(encoded_data):
                    rolling_key = (rolling_key * _ROLLING_KEY_MULTIPLIER + _ROLLING_KEY_INCREMENT) & _BYTE_MASK
        elif self.encoding == EncodingScheme.ADD_SHIFT:
            instructions.extend(
                f"sub byte [rsp+{reference.stack_buffer_offset + index}], {build.shift}"
                for index in range(len(encoded_data))
            )
        instructions.extend(
            (
                (
                    f"lea {reference.register}, [rsp+{reference.stack_buffer_offset}]"
                    if reference.stack_buffer_offset
                    else f"lea {reference.register}, [rsp]"
                ),
                f"call 0x{reference.call_target:x}",
                f"add rsp, {allocation}",
                "ret" if reference.transfer_kind == "jmp" else f"jmp 0x{reference.continuation:x}",
            )
        )
        return instructions

    def _thumb_stack_stub_instructions(
        self,
        build: _StackBuild,
        reference: _StringReference,
    ) -> list[str]:
        allocation = _stack_allocation_size(len(build.original_data))
        instructions = ["push {r4, lr}", f"sub sp, sp, #{allocation}"]
        for index, byte in enumerate(build.encoded_data):
            instructions.append(f"mov.w r4, #0x{byte:02x}")
            if self.encoding == EncodingScheme.XOR_SINGLE:
                instructions.append(f"eor.w r4, r4, #0x{build.key:02x}")
            elif self.encoding == EncodingScheme.ADD_SHIFT:
                instructions.append(f"sub.w r4, r4, #{build.shift}")
            instructions.append(f"strb r4, [sp, #{index}]")
        instructions.extend(
            (
                "mov r0, sp",
                f"bl 0x{reference.call_target:x}",
                f"add sp, sp, #{allocation}",
                "ldr r4, [sp, #0]",
                "ldr lr, [sp, #4]",
                f"add sp, sp, #{_ARM32_STACK_ALIGNMENT}",
                f"b.w 0x{reference.continuation:x}",
            )
        )
        return instructions

    def _arm32_stack_stub_instructions(
        self,
        build: _StackBuild,
        reference: _StringReference,
    ) -> list[str]:
        allocation = _stack_allocation_size(len(build.original_data))
        instructions = ["push {r4, lr}", f"sub sp, sp, #{allocation}"]
        for index, byte in enumerate(build.encoded_data):
            instructions.append(f"mov r4, #0x{byte:02x}")
            if self.encoding == EncodingScheme.XOR_SINGLE:
                instructions.append(f"eor r4, r4, #0x{build.key:02x}")
            elif self.encoding == EncodingScheme.ADD_SHIFT:
                instructions.append(f"sub r4, r4, #{build.shift}")
            instructions.append(f"strb r4, [sp, #{index}]")
        instructions.extend(
            (
                "mov r0, sp",
                f"bl 0x{reference.call_target:x}",
                f"add sp, sp, #{allocation}",
                "ldr r4, [sp, #0]",
                "ldr lr, [sp, #4]",
                f"add sp, sp, #{_ARM32_STACK_ALIGNMENT}",
                f"b 0x{reference.continuation:x}",
            )
        )
        return instructions

    def _arm64_stack_stub_instructions(
        self,
        build: _StackBuild,
        reference: _StringReference,
    ) -> list[str]:
        allocation = _stack_allocation_size(len(build.original_data) + 8)
        instructions = [f"sub sp, sp, #{allocation}"]
        if self.encoding == EncodingScheme.XOR_SINGLE:
            instructions.append(f"mov w10, #{build.key}")
        for index, byte in enumerate(build.encoded_data):
            instructions.append(f"mov w9, #{byte}")
            if self.encoding == EncodingScheme.XOR_SINGLE:
                instructions.append("eor w9, w9, w10")
            elif self.encoding == EncodingScheme.ADD_SHIFT:
                instructions.append(f"sub w9, w9, #{build.shift}")
            instructions.append(f"strb w9, [sp, #{index}]")
        instructions.extend(
            (
                f"str x30, [sp, #{allocation - 8}]",
                "mov x0, sp",
                f"bl 0x{reference.call_target:x}",
                f"ldr x30, [sp, #{allocation - 8}]",
                f"add x11, sp, #{allocation}",
                "mov sp, x11",
                f"b 0x{reference.continuation:x}",
            )
        )
        return instructions

    @staticmethod
    def _assemble_instructions(binary: Any, instructions: list[str], start_address: int) -> bytes | None:
        assembled = bytearray()
        address = start_address
        for instruction in instructions:
            try:
                encoded = binary.assemble(instruction, function_addr=address)
            except (OSError, RuntimeError, TypeError, ValueError):
                return None
            if not encoded:
                return None
            assembled.extend(encoded)
            address += len(encoded)
        return bytes(assembled)

    def _prepare_rewrite(self, binary: Any, string_info: dict[str, Any]) -> _PreparedRewrite | None:
        string_address = string_info["address"]
        string_size = string_info["size"]
        original_string = binary.read_bytes(string_address, string_size + 1)
        reference = _find_string_reference(binary, string_address)
        prepared: _PreparedRewrite | None = None
        if (
            original_string == string_info["data"] + b"\x00"
            and reference is not None
            and reference.span >= _RELATIVE_JUMP_SIZE
            and (reference.register in {"x0", "r0", "r0_a32"} or self._has_safe_stack_layout(binary, reference))
            and (reference.register not in {"r0", "r0_a32"} or self._has_safe_arm32_stack_layout(binary, reference))
            and self.encoding in _SUPPORTED_APPLY_ENCODINGS
            and (
                reference.register not in {"x0", "r0", "r0_a32"}
                or self.encoding in {EncodingScheme.XOR_SINGLE, EncodingScheme.ADD_SHIFT}
            )
        ):
            key = random.randint(0x10, 0xEF)
            shift = random.randint(1, 50)
            encoded_data = _encoded_data(original_string, self.encoding, key, shift)
            if encoded_data is not None:
                junk_offsets = tuple(
                    index
                    for index in range(len(encoded_data))
                    if self.interleave_junk and random.chance(self.junk_probability)
                )
                build = _StackBuild(original_string, encoded_data, key, shift, junk_offsets)
                instructions = self._stack_stub_instructions(build, reference)
                provisional = self._assemble_instructions(binary, instructions, reference.reference_address)
                if provisional is not None:
                    prepared = _PreparedRewrite(string_address, original_string, reference, build, provisional)
        return prepared

    @staticmethod
    def _restore_writes(binary: Any, writes: tuple[tuple[int, bytes], ...]) -> None:
        failures: list[Exception] = []
        for address, original in reversed(writes):
            try:
                binary.write_bytes(address, original)
            except Exception as error:
                failures.append(error)
            try:
                restored = binary.read_bytes(address, len(original)) == original
            except Exception as error:
                restored = False
                failures.append(error)
            if not restored:
                failures.append(OSError(f"stack-string rollback failed at 0x{address:x}"))

        if failures:
            rollback_error = MutationRollbackError(
                "Stack-string rewrite rollback could not verify all modified bytes; binary must not be saved"
            )
            raise rollback_error from failures[0]

    @classmethod
    def _write_transactionally(
        cls,
        binary: Any,
        writes: tuple[tuple[int, bytes, bytes], ...],
    ) -> bool:
        """Apply cave, literal, and entry writes as one verified transaction."""
        try:
            for address, replacement, original in writes:
                if len(replacement) != len(original) or binary.read_bytes(address, len(original)) != original:
                    return False
        except Exception:
            return False

        attempted: list[tuple[int, bytes]] = []
        for address, replacement, original in writes:
            # Include the target before writing because a false result or
            # exception can still follow a partial write.
            attempted.append((address, original))
            try:
                written = binary.write_bytes(address, replacement)
                matches = binary.read_bytes(address, len(replacement)) == replacement
            except Exception:
                written = matches = False
            if not written or not matches:
                cls._restore_writes(binary, tuple(attempted))
                return False
        return True

    def _validate_rewrite(
        self,
        binary: Any,
        record: Any,
        writes: tuple[tuple[int, bytes, bytes], ...],
    ) -> bool:
        """Validate a committed rewrite and restore its bytes without a session checkpoint."""
        if self._validation_manager is None:
            return True

        original_writes = tuple((address, original) for address, _replacement, original in writes)
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception as validation_error:
            try:
                self._restore_writes(binary, original_writes)
            except MutationRollbackError as rollback_error:
                if self._records and self._records[-1] is record:
                    self._records.pop()
                raise rollback_error from validation_error
            if self._records and self._records[-1] is record:
                self._records.pop()
            raise

        if outcome.passed:
            return True

        try:
            self._restore_writes(binary, original_writes)
        finally:
            if self._records and self._records[-1] is record:
                self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Stack-string mutation validation failed")
        return False

    def _install_payload(self, binary: Any, prepared: _PreparedRewrite, allocation: Any) -> _InstalledPayload | None:
        instructions = self._stack_stub_instructions(prepared.build, prepared.reference)
        actual = self._assemble_instructions(binary, instructions, allocation.address)
        if actual is None or len(actual) > allocation.size:
            return None
        original_cave = binary.read_bytes(allocation.address, allocation.size)
        original_site = binary.read_bytes(prepared.reference.reference_address, prepared.reference.span)
        arm64 = prepared.reference.register == "x0"
        thumb = prepared.reference.register == "r0"
        arm32_a32 = prepared.reference.register == "r0_a32"
        trampoline = (
            _arm64_branch(prepared.reference.reference_address, allocation.address)
            if arm64
            else (
                self._assemble_instructions(
                    binary,
                    [f"b.w 0x{allocation.address:x}"],
                    prepared.reference.reference_address,
                )
                if thumb
                else (
                    self._assemble_instructions(
                        binary,
                        [f"b 0x{allocation.address:x}"],
                        prepared.reference.reference_address,
                    )
                    if arm32_a32
                    else (
                        _relative_call(prepared.reference.reference_address, allocation.address)
                        if prepared.reference.caller_cleanup_bytes
                        else _relative_jump(prepared.reference.reference_address, allocation.address)
                    )
                )
            )
        )
        if len(original_cave) != allocation.size or len(original_site) != prepared.reference.span or trampoline is None:
            return None
        padding = b"\x1f\x20\x03\xd5" if arm64 else _THUMB_NOP if thumb else _ARM32_NOP if arm32_a32 else b"\x90"
        return _InstalledPayload(
            actual + padding * ((allocation.size - len(actual)) // len(padding)),
            original_cave,
            original_site,
            trampoline + padding * ((prepared.reference.span - len(trampoline)) // len(padding)),
        )

    def _install_rewrite(self, binary: Any, prepared: _PreparedRewrite) -> bool:
        reference = prepared.reference
        injector = CodeCaveInjector(binary, min_cave_size=len(prepared.provisional))
        cave = injector.find_cave_for_code(len(prepared.provisional), require_executable=True)
        if cave is None:
            return False
        alignment = (
            4 if prepared.reference.register in {"x0", "r0_a32"} else 2 if prepared.reference.register == "r0" else 1
        )
        allocation = injector.allocate_from_cave(cave, len(prepared.provisional), alignment=alignment)
        payload = self._install_payload(binary, prepared, allocation)
        if payload is None:
            return False

        writes = (
            (allocation.address, payload.actual, payload.original_cave),
            (prepared.string_address, prepared.build.encoded_data, prepared.original_string),
            (reference.reference_address, payload.patched_site, payload.original_site),
        )
        if not self._write_transactionally(binary, writes):
            return False

        record = self._record_mutation(
            function_address=reference.function_address,
            start_address=reference.reference_address,
            end_address=reference.reference_address + reference.span - 1,
            original_bytes=payload.original_site,
            mutated_bytes=payload.patched_site,
            original_disasm=reference.reference_text,
            mutated_disasm=f"{'b' if prepared.reference.register in {'x0', 'r0_a32'} else 'jmp'} "
            f"0x{allocation.address:x} ; stack string call bridge",
            mutation_kind="stack_strings",
            metadata={
                "string_address": prepared.string_address,
                "string_size": len(prepared.original_string),
                "cave_address": allocation.address,
                "cave_size": allocation.size,
                "encoding": self.encoding,
                "junk_instruction_count": len(prepared.build.junk_offsets),
                "affected_instruction_mnemonics": _affected_instruction_mnemonics(reference, self.encoding),
            },
        )
        return self._validate_rewrite(binary, record, writes)

    def _rewrite_string(self, binary: Any, string_info: dict[str, Any]) -> bool:
        try:
            prepared = self._prepare_rewrite(binary, string_info)
            return prepared is not None and self._install_rewrite(binary, prepared)
        except MutationRollbackError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            if self._rollback_policy == "fail-fast":
                raise
            logger.debug("Skipping stack string at 0x%x: %s", string_info["address"], error)
            return False

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply stack string transformation.

        Args:
            binary: Any to transform

        Returns:
            Statistics dictionary
        """
        self._reset_random()
        logger.info("Applying stack strings transformation")

        if not self._supports_apply_target(binary):
            return {
                "strings_found": 0,
                "strings_transformed": 0,
                "strings_previewed": 0,
                "strings_skipped": 0,
                "encoding_used": self.encoding,
                "junk_interleaved": self.interleave_junk,
                "transformation_status": "unsupported-target",
                "transformation_reason": (
                    "runtime rewriting supports ELF, Mach-O, and PE x86-64; fixed ELF i386 ET_EXEC and Mach-O "
                    "i386 MH_OBJECT cdecl calls; PE x86 cdecl calls; and bounded ARM32, Thumb, and AArch64 profiles"
                ),
            }

        self._ensure_analyzed(binary)

        all_strings = []
        transformed_count = 0
        skipped_count = 0

        try:
            sections = binary.r2.cmdj("iSj") or []
        except Exception as e:
            logger.warning(f"Failed to get sections: {e}")
            sections = []

        for section in sections:
            section_name = str(section.get("name", ""))
            if not (
                section_name.startswith((".rodata", ".rdata", ".data.rel.ro")) or section_name.endswith(".__cstring")
            ):
                continue

            strings = self._find_strings_in_section(binary, section)
            all_strings.extend(strings)

        logger.info(f"Found {len(all_strings)} strings")

        for string_info in all_strings[: self.config.get("max_strings", _MAX_STRINGS_PER_BINARY)]:
            if not random.chance(self.probability):
                skipped_count += 1
                continue

            string_data = string_info.get("data", b"")
            if not string_data:
                skipped_count += 1
                continue

            if self._rewrite_string(binary, string_info):
                transformed_count += 1
                logger.debug("Rewrote stack string at 0x%x", string_info["address"])
            else:
                skipped_count += 1

        return {
            "strings_found": len(all_strings),
            "strings_transformed": transformed_count,
            "mutations_applied": transformed_count,
            "strings_previewed": 0,
            "strings_skipped": skipped_count,
            "encoding_used": self.encoding,
            "junk_interleaved": self.interleave_junk,
            "transformation_status": "applied" if transformed_count else "no-op",
            "transformation_reason": "unsupported references or unavailable executable caves were skipped",
        }

    def preview_string(self, string: str, arch: str = "x64") -> str:
        """
        Preview what a string would look like after transformation.

        Args:
            string: String to preview
            arch: Target architecture

        Returns:
            Assembly code preview
        """
        string_data = string.encode("utf-8") + b"\x00"
        asm, _ = self._generate_stack_string_asm(string_data, arch)
        return asm


__all__ = [
    "EncodingScheme",
    "StackStringOptions",
    "StackStringsPass",
    "_add_shift_decode_loop_x64",
    "_format_plain_stack_byte",
    "_xor_rolling_decode_loop_x64",
    "_xor_single_decode_loop_x64",
    "add_shift_encode",
    "find_printable_strings",
    "generate_aes_decode_asm_x64",
    "generate_aes_decode_asm_x86",
    "generate_stack_string_x64",
    "generate_stack_string_x86",
    "xor_bytes",
    "xor_rolling",
]
