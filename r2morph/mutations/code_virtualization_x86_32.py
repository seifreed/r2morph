"""Bounded IA-32 code-virtualization backend.

This backend deliberately implements only ``mov eax, imm32`` runs.  It does
not share the x86-64 bytecode or interpreter and rejects any image whose
fixed-address contract cannot be proven.
"""

from __future__ import annotations

import logging
import struct
from typing import Any

logger = logging.getLogger(__name__)

_PE_SIGNATURE = b"PE\0\0"
_PE32_MAGIC = 0x10B
_PE_RELOCS_STRIPPED = 0x0001
_PE_DLL_DYNAMIC_BASE = 0x0040
_MACHO_MAGIC = b"\xce\xfa\xed\xfe"
_CPU_TYPE_I386 = 7
_MH_EXECUTE = 2
_MH_PIE = 0x00200000
_LC_SEGMENT = 1
_LC_CODE_SIGNATURE = 0x1D
_LC_SEGMENT_SIZE = 56
_SECTION_SIZE = 68
_MAX_CAVE_SIZE = 1 << 20
_MIN_CAVE_SIZE = 64
_DWORD_MAX = 0xFFFFFFFF
_PE_DOS_HEADER_SIZE = 0x40
_PE_COFF_HEADER_SIZE = 24
_PE32_OPTIONAL_HEADER_MIN_SIZE = 96
_PE_MACHINE_I386 = 0x14C
_PE_DIRECTORY_EXCEPTION = 3
_PE_DIRECTORY_RELOCATIONS = 5
_MACHO_HEADER_SIZE = 28
_MACHO_COMMAND_HEADER_SIZE = 8
_MACHO_RET = 0xC3
_X86_NOP = 0x90
_INTERPRETER_SIZE = 44
_X86_32_BITS = 32
_REL32_JMP_SIZE = 5


def encode_mov_eax_bytecode(immediates: tuple[int, ...]) -> bytes:
    """Encode a non-empty sequence of ``mov eax, imm32`` VM operations."""
    if not immediates:
        raise ValueError("an IA-32 VM run must contain at least one operation")
    if any(not isinstance(value, int) or not 0 <= value <= _DWORD_MAX for value in immediates):
        raise ValueError("MOV EAX immediates must be unsigned 32-bit integers")
    return b"".join(b"\x01" + struct.pack("<I", value) for value in immediates) + b"\0"


def build_x86_32_blob(cave_vaddr: int, continuation_vaddr: int, immediates: tuple[int, ...]) -> bytes:
    """Build a small IA-32 interpreter, preserving flags and nonvolatile GPRs."""
    bytecode = encode_mov_eax_bytecode(immediates)
    # pushfd; save all GPRs except EAX (the VM result); ESI addresses bytecode.
    code = bytearray(b"\x9c\x53\x51\x52\x56\x57\x55\xbe\0\0\0\0")
    bytecode_address = cave_vaddr + _INTERPRETER_SIZE
    if not 0 <= cave_vaddr <= _DWORD_MAX or not 0 <= continuation_vaddr <= _DWORD_MAX:
        raise ValueError("IA-32 VM addresses are outside the 32-bit address space")
    if bytecode_address > _DWORD_MAX:
        raise ValueError("IA-32 VM bytecode address is outside the 32-bit address space")
    struct.pack_into("<I", code, 8, bytecode_address)
    loop_offset = len(code)
    code.extend(b"\x80\x3e\x00\x74\0\x80\x3e\x01\x75\0\x46\x8b\x06\x83\xc6\x04\xeb\0")
    done_offset = len(code)
    code.extend(b"\x5d\x5f\x5e\x5a\x59\x5b\x9d\xe9\0\0\0\0")
    invalid_offset = len(code)
    code.extend(b"\x0f\x0b")
    # JZ -> restore state, JNE -> fail closed, JMP -> dispatch next opcode.
    code[loop_offset + 4] = (done_offset - (loop_offset + 5)) & 0xFF
    code[loop_offset + 9] = (invalid_offset - (loop_offset + 10)) & 0xFF
    code[loop_offset + 17] = (loop_offset - (loop_offset + 18)) & 0xFF
    jump_at = done_offset + 7
    rel32 = continuation_vaddr - (cave_vaddr + jump_at + 5)
    if not -(1 << 31) <= rel32 < (1 << 31):
        raise ValueError("IA-32 trampoline continuation is outside rel32 range")
    struct.pack_into("<i", code, jump_at + 1, rel32)
    if len(code) != _INTERPRETER_SIZE:
        raise AssertionError(f"IA-32 interpreter layout changed unexpectedly: {len(code)} bytes")
    return bytes(code) + bytecode


def _read_physical(binary: Any, offset: int, size: int) -> bytes:
    binary.r2.cmd("e io.va=0")
    try:
        result = binary.r2.cmd(f"p8 {size} @ {offset}").strip()
        return bytes.fromhex(result) if result else b""
    finally:
        binary.r2.cmd("e io.va=1")


def _pe32_fixed_image(binary: Any) -> int | None:  # noqa: PLR0911
    dos = _read_physical(binary, 0, _PE_DOS_HEADER_SIZE)
    if len(dos) != _PE_DOS_HEADER_SIZE or dos[:2] != b"MZ":
        return None
    pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
    header = _read_physical(binary, pe_offset, _PE_COFF_HEADER_SIZE)
    if len(header) != _PE_COFF_HEADER_SIZE or header[:4] != _PE_SIGNATURE:
        return None
    machine, _, _, _, _, optional_size, characteristics = struct.unpack_from("<HHIIIHH", header, 4)
    if machine != _PE_MACHINE_I386 or not characteristics & _PE_RELOCS_STRIPPED:
        return None
    optional = _read_physical(binary, pe_offset + 24, optional_size)
    if (
        len(optional) != optional_size
        or optional_size < _PE32_OPTIONAL_HEADER_MIN_SIZE
        or struct.unpack_from("<H", optional)[0] != _PE32_MAGIC
    ):
        return None
    if struct.unpack_from("<H", optional, 70)[0] & _PE_DLL_DYNAMIC_BASE:
        return None
    directories = struct.unpack_from("<I", optional, 92)[0]
    if directories <= _PE_DIRECTORY_RELOCATIONS or optional_size < _PE32_OPTIONAL_HEADER_MIN_SIZE + directories * 8:
        return None
    exception_rva, exception_size = struct.unpack_from(
        "<II", optional, _PE32_OPTIONAL_HEADER_MIN_SIZE + _PE_DIRECTORY_EXCEPTION * 8
    )
    reloc_rva, reloc_size = struct.unpack_from(
        "<II", optional, _PE32_OPTIONAL_HEADER_MIN_SIZE + _PE_DIRECTORY_RELOCATIONS * 8
    )
    if any((exception_rva, exception_size, reloc_rva, reloc_size)):
        return None
    image_base = int(struct.unpack_from("<I", optional, 28)[0])
    image_size = int(struct.unpack_from("<I", optional, 56)[0])
    if not image_base or image_base & 0xFFFF or image_base + image_size > _DWORD_MAX + 1:
        return None
    return image_base


def _macho_i386_text(binary: Any) -> tuple[int, bytes, int] | None:  # noqa: PLR0911, PLR0912
    image = binary.path.read_bytes()
    if len(image) < _MACHO_HEADER_SIZE or image[:4] != _MACHO_MAGIC:
        return None
    _, cpu, _, filetype, ncmds, sizeofcmds, flags = struct.unpack_from("<IiiIIII", image)
    commands_end = _MACHO_HEADER_SIZE + sizeofcmds
    if cpu != _CPU_TYPE_I386 or filetype != _MH_EXECUTE or flags & _MH_PIE or commands_end > len(image):
        return None
    cursor = _MACHO_HEADER_SIZE
    text: tuple[int, int, int] | None = None
    text_segment_seen = False
    for _ in range(ncmds):
        if cursor + _MACHO_COMMAND_HEADER_SIZE > commands_end:
            return None
        cmd, cmdsize = struct.unpack_from("<II", image, cursor)
        if cmdsize < _MACHO_COMMAND_HEADER_SIZE or cursor + cmdsize > commands_end or cmd == _LC_CODE_SIGNATURE:
            return None
        if cmd == _LC_SEGMENT:
            if cmdsize < _LC_SEGMENT_SIZE:
                return None
            segname, vmaddr, vmsize, fileoff, filesize, _, initprot, nsects = struct.unpack_from(
                "<16sIIIIiiI", image, cursor + 8
            )
            if cmdsize < _LC_SEGMENT_SIZE + nsects * _SECTION_SIZE:
                return None
            if segname.split(b"\0", 1)[0] == b"__TEXT":
                if text_segment_seen:
                    return None
                text_segment_seen = True
                if (
                    fileoff != 0
                    or not initprot & 4
                    or vmsize < filesize
                    or fileoff + filesize > len(image)
                    or vmaddr + vmsize > 1 << 32
                ):
                    return None
                for index in range(nsects):
                    base = cursor + _LC_SEGMENT_SIZE + index * _SECTION_SIZE
                    sectname, seg = struct.unpack_from("<16s16s", image, base)
                    section_name = sectname.split(b"\0", 1)[0]
                    if section_name in {b"__eh_frame", b"__unwind_info", b"__compact_unwind"}:
                        return None
                    if section_name == b"__text":
                        address, size, offset = struct.unpack_from("<III", image, base + 32)
                        reloff, nreloc = struct.unpack_from("<II", image, base + 48)
                        if (
                            seg.split(b"\0", 1)[0] != b"__TEXT"
                            or reloff
                            or nreloc
                            or not size
                            or offset + size > fileoff + filesize
                            or offset + size > len(image)
                            or offset < fileoff
                            or address - vmaddr != offset - fileoff
                            or address < vmaddr
                            or address + size > vmaddr + vmsize
                            or address + size > 1 << 32
                        ):
                            return None
                        if text is not None:
                            return None
                        text = (address, offset, size)
        cursor += cmdsize
    if cursor != commands_end or text is None:
        return None
    absolute_address, file_offset, size = text
    sections = binary.r2.cmdj("iSj") or []
    matches = [
        section
        for section in sections
        if isinstance(section, dict)
        and str(section.get("name", "")).endswith("__text")
        and section.get("paddr") == file_offset
        and isinstance(section.get("vaddr"), int)
        and int(section.get("size", 0)) >= size
    ]
    if len(matches) != 1:
        return None
    r2_address = int(matches[0]["vaddr"])
    runtime_bias = absolute_address - r2_address
    if runtime_bias < 0 or absolute_address + size > _DWORD_MAX + 1:
        return None
    return r2_address, image[file_offset : file_offset + size], runtime_bias


def fixed_image_runtime_bias(binary: Any) -> int | None:
    """Return the fixed image base required by interpreter absolute addresses."""
    info = binary.get_arch_info()
    image_format = str(info.get("format", "")).lower()
    if image_format.startswith("pe"):
        return _pe32_fixed_image(binary)
    if image_format.startswith("mach"):
        text = _macho_i386_text(binary)
        return None if text is None else text[2]
    return None


def find_fixed_image_cave(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912
    """Find a file-backed, executable, unreferenced cave for PE32 or i386 MH_EXECUTE."""
    info = binary.get_arch_info()
    fmt, arch, bits = str(info.get("format", "")).lower(), str(info.get("arch", "")).lower(), info.get("bits")
    if bits != _X86_32_BITS or arch not in {"x86", "i386"}:
        return None
    refs = binary.r2.cmdj("axlj")
    if not isinstance(refs, list):
        return None
    targets = set()
    for ref in refs:
        if not isinstance(ref, dict):
            return None
        target = ref.get("to", ref.get("addr"))
        if not isinstance(target, int):
            return None
        targets.add(target)
    candidates: list[tuple[int, int]] = []
    if fmt.startswith("pe"):
        if _pe32_fixed_image(binary) is None:
            return None
        try:
            from r2morph.relocations.cave_finder import CaveFinder  # noqa: PLC0415

            caves = CaveFinder(binary, min_size=1, protect_nop_instructions=True).find_caves()
            sections = binary.r2.cmdj("iSj") or []
            executable_ranges = [
                (int(section["vaddr"]), int(section["vaddr"]) + int(section["size"]))
                for section in sections
                if isinstance(section, dict) and "x" in str(section.get("perm", ""))
            ]
        except Exception:
            return None
        for cave in caves:
            start, size = int(cave.address), int(cave.size)
            if size > _MAX_CAVE_SIZE or not any(a <= start and start + size <= b for a, b in executable_ranges):
                continue
            if not any(start <= target < start + size for target in targets):
                candidates.append((start, size))
    elif fmt.startswith("mach"):
        text = _macho_i386_text(binary)
        if text is None:
            return None
        address, data, _runtime_bias = text
        index = 1
        while index < len(data):
            if data[index - 1] != _MACHO_RET or data[index] != _X86_NOP:
                index += 1
                continue
            start = index
            while index < len(data) and data[index] == _X86_NOP and index - start < _MAX_CAVE_SIZE:
                index += 1
            cave_address, size = address + start, index - start
            if size >= _MIN_CAVE_SIZE and not any(cave_address <= ref < cave_address + size for ref in targets):
                candidates.append((cave_address, size))
    return max(candidates, key=lambda item: (item[1], -item[0])) if candidates else None


def install_blob(binary: Any, start: int, original: bytes, cave: tuple[int, int], blob: bytes) -> bool:
    """Install a blob and trampoline with read-back and two-site rollback."""
    cave_address, cave_size = cave
    if (
        len(original) < _REL32_JMP_SIZE
        or len(blob) > cave_size
        or binary.read_bytes(cave_address, len(blob)) != bytes([_X86_NOP]) * len(blob)
    ):
        return False
    displacement = cave_address - (start + _REL32_JMP_SIZE)
    if not -(1 << 31) <= displacement < (1 << 31):
        return False
    trampoline = b"\xe9" + struct.pack("<i", displacement) + b"\x90" * (len(original) - _REL32_JMP_SIZE)
    try:
        if not binary.write_bytes(cave_address, blob) or binary.read_bytes(cave_address, len(blob)) != blob:
            raise OSError("IA-32 VM cave write verification failed")
        if not binary.write_bytes(start, trampoline) or binary.read_bytes(start, len(trampoline)) != trampoline:
            raise OSError("IA-32 VM trampoline write verification failed")
    except Exception:
        try:
            restore_installation(binary, start, original, cave, blob)
        except Exception:
            logger.exception("IA-32 VM installation rollback failed at 0x%x", start)
            raise
        return False
    return True


def restore_installation(binary: Any, start: int, original: bytes, cave: tuple[int, int], blob: bytes) -> None:
    """Restore and verify both modified sites, attempting each even if one fails."""
    cave_address = cave[0]
    sites = (
        (start, original, "original-code"),
        (cave_address, bytes([_X86_NOP]) * len(blob), "code-cave"),
    )
    errors: list[Exception] = []
    for address, expected, description in sites:
        try:
            if not binary.write_bytes(address, expected):
                raise OSError(f"IA-32 {description} rollback write failed")
            if binary.read_bytes(address, len(expected)) != expected:
                raise OSError(f"IA-32 {description} rollback read-back mismatch")
        except Exception as exc:
            errors.append(exc)
    if errors:
        raise OSError(f"IA-32 rollback could not verify all {len(sites)} sites: {errors}") from errors[0]
