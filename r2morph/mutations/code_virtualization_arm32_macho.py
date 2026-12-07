# ruff: noqa: PLR2004
"""Fail-closed Mach-O ARMv7/A32 single-op virtualization preview.

This target layer accepts only non-PIE static MH_EXECUTE images, complete
``MOV r0, #imm8; BX lr`` leaf functions, and file-backed executable NOP caves.
It deliberately does not claim general Mach-O ARM support.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger(__name__)

_MH_MAGIC: Final = 0xFEEDFACE
_CPU_TYPE_ARM: Final = 12
_CPU_SUBTYPE_ARM_V7: Final = 9
_MH_EXECUTE: Final = 2
_MH_PIE: Final = 0x00200000
_MH_DYLDLINK: Final = 0x4
_LC_SEGMENT: Final = 0x1
_LC_SYMTAB: Final = 0x2
_LC_DYSYMTAB: Final = 0xB
_LC_UNIXTHREAD: Final = 0x5
_LC_VERSION_MIN_IPHONEOS: Final = 0x25
_LC_UUID: Final = 0x1B
_LC_SOURCE_VERSION: Final = 0x2A
_LC_BUILD_VERSION: Final = 0x32
_LC_ALLOWED: Final = {
    _LC_SEGMENT,
    _LC_SYMTAB,
    _LC_DYSYMTAB,
    _LC_UNIXTHREAD,
    _LC_VERSION_MIN_IPHONEOS,
    _LC_UUID,
    _LC_SOURCE_VERSION,
    _LC_BUILD_VERSION,
}
_VM_PROT_EXECUTE: Final = 0x4
_VM_PROT_WRITE: Final = 0x2
_SECTION_PURE_INSTRUCTIONS: Final = 0x80000000
_FORBIDDEN_SECTIONS: Final = {b"__eh_frame", b"__unwind_info", b"__compact_unwind"}
_A32_NOP: Final = b"\x00\x00\xa0\xe1"  # mov r0, r0
_A32_BX_LR: Final = b"\x1e\xff\x2f\xe1"
_A32_BYTECODE_OFFSET: Final = 40
_MAX_LOAD_COMMANDS: Final = 4096
_MAX_CAVE_SIZE: Final = 0x10000


@dataclass(frozen=True, slots=True)
class MachOA32Image:
    text_address: int
    text_size: int
    text_offset: int
    text_bytes: bytes
    runtime_bias: int


@dataclass(frozen=True, slots=True)
class MachOA32Candidate:
    entry: int
    continuation: int
    immediate: int
    original: bytes
    runtime_bias: int = 0


@dataclass(frozen=True, slots=True)
class MachOA32Installation:
    entry: int
    cave: int
    original_entry: bytes
    original_cave: bytes
    trampoline: bytes
    blob: bytes


def _read_file(binary: Any) -> bytes | None:
    try:
        data = Path(binary.path).read_bytes()
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    return data or None


def _parse_image(binary: Any, data: bytes) -> MachOA32Image | None:  # noqa: PLR0911, PLR0912, PLR0915
    if len(data) < 28:
        return None
    magic, cpu_type, cpu_subtype, file_type, command_count, command_bytes, flags = struct.unpack_from("<IiiIIII", data)
    command_end = 28 + command_bytes
    if (
        magic != _MH_MAGIC
        or cpu_type != _CPU_TYPE_ARM
        or cpu_subtype & 0x00FFFFFF != _CPU_SUBTYPE_ARM_V7
        or file_type != _MH_EXECUTE
        or flags & (_MH_PIE | _MH_DYLDLINK)
        or not 1 <= command_count <= _MAX_LOAD_COMMANDS
        or command_count * 8 > command_bytes
        or command_end > len(data)
    ):
        return None

    cursor = 28
    text_segment: tuple[int, int, int, int] | None = None
    text_section: tuple[int, int, int, int] | None = None
    segments: list[tuple[int, int, int, int]] = []
    for _ in range(command_count):
        if cursor + 8 > command_end:
            return None
        command, command_size = struct.unpack_from("<II", data, cursor)
        if command_size < 8 or cursor + command_size > command_end or command not in _LC_ALLOWED:
            return None
        if command == _LC_SEGMENT:
            if command_size < 56:
                return None
            segname, vmaddr, vmsize, file_offset, file_size, _maxprot, initprot, section_count = struct.unpack_from(
                "<16sIIIIiiI", data, cursor + 8
            )
            if command_size < 56 + section_count * 68:
                return None
            segname = segname.split(b"\0", 1)[0]
            if file_offset + file_size > len(data) or file_size > vmsize or vmaddr + vmsize > 0x100000000:
                return None
            segments.append((vmaddr, vmsize, file_offset, file_size))
            if segname == b"__TEXT":
                if (
                    text_segment is not None
                    or file_offset != 0
                    or vmsize < file_size
                    or not initprot & _VM_PROT_EXECUTE
                    or initprot & _VM_PROT_WRITE
                ):
                    return None
                text_segment = (vmaddr, vmsize, file_offset, file_size)
            for index in range(section_count):
                section_offset = cursor + 56 + index * 68
                sectname, section_segname, address, size, offset, _align, _reloff, relocation_count = (
                    struct.unpack_from("<16s16sIIIIII", data, section_offset)
                )
                sectname = sectname.split(b"\0", 1)[0]
                section_segname = section_segname.split(b"\0", 1)[0]
                if sectname in _FORBIDDEN_SECTIONS or relocation_count:
                    return None
                if sectname != b"__text":
                    continue
                section_flags = struct.unpack_from("<I", data, section_offset + 56)[0]
                if (
                    text_section is not None
                    or segname != b"__TEXT"
                    or section_segname != b"__TEXT"
                    or not size
                    or address & 3
                    or offset & 3
                    or offset < file_offset
                    or offset + size > file_offset + file_size
                    or address < vmaddr
                    or address + size > vmaddr + vmsize
                    or section_flags & _SECTION_PURE_INSTRUCTIONS == 0
                ):
                    return None
                text_section = (address, size, offset, section_flags)
        cursor += command_size
    if cursor != command_end or text_segment is None or text_section is None:
        return None
    if any(left[1] > right[0] for left, right in pairwise(sorted(segments, key=lambda item: item[0]))):
        return None
    file_ranges = sorted(
        (file_offset, file_offset + file_size) for _, _, file_offset, file_size in segments if file_size
    )
    if any(left[1] > right[0] for left, right in pairwise(file_ranges)):
        return None
    section_address, section_size, section_offset, _section_flags = text_section
    segment_address, segment_size, segment_file_offset, segment_file_size = text_segment
    if (
        section_address + section_size > segment_address + segment_size
        or section_address - segment_address != section_offset - segment_file_offset
        or section_offset + section_size > segment_file_size
    ):
        return None

    try:
        arch = binary.get_arch_info()
        sections = binary.r2.cmdj("iSj")
    except Exception:
        return None
    if (
        str(arch.get("format", "")).lower() not in {"mach0", "mach-o", "macho"}
        or arch.get("bits") != 32
        or str(arch.get("arch", "")).lower() != "arm"
        or not isinstance(sections, list)
    ):
        return None
    mapped_address = None
    for section in sections:
        if not isinstance(section, dict) or not str(section.get("name", "")).endswith("__text"):
            continue
        try:
            virtual_address, physical_address, virtual_size = (int(section[key]) for key in ("vaddr", "paddr", "size"))
        except (KeyError, TypeError, ValueError):
            return None
        if physical_address == section_offset and virtual_size == section_size:
            mapped_address = virtual_address
            break
    if mapped_address is None:
        return None
    content = data[section_offset : section_offset + section_size]
    try:
        if binary.read_bytes(mapped_address, section_size) != content:
            return None
    except Exception:
        return None
    return MachOA32Image(mapped_address, section_size, section_offset, content, section_address - mapped_address)


def validate_target(binary: Any) -> MachOA32Image | None:
    """Return the file-backed A32 text mapping only for the strict static loader contract."""
    data = _read_file(binary)
    if data is None:
        return None
    return _parse_image(binary, data)


def find_candidate(binary: Any, entry: int) -> MachOA32Candidate | None:  # noqa: PLR0911, PLR0912
    image = validate_target(binary)
    if image is None or entry & 3 or not image.text_address <= entry < image.text_address + image.text_size:
        return None
    try:
        info = binary.r2.cmdj(f"afij @ 0x{entry:x}")
        disassembly = binary.r2.cmdj(f"pdfj @ 0x{entry:x}")
    except Exception:
        return None
    if not isinstance(info, list) or len(info) != 1 or not isinstance(disassembly, dict):
        return None
    function = info[0]
    operations = disassembly.get("ops")
    try:
        start = int(function["addr"])
        size = int(function["size"])
        disasm_start = int(disassembly["addr"])
        disasm_size = int(disassembly["size"])
        count = int(function["ninstrs"])
    except (KeyError, TypeError, ValueError):
        return None
    if (
        start != entry
        or disasm_start != entry
        or size != 8
        or disasm_size != 8
        or count != 2
        or function.get("type") != "fcn"
        or function.get("nbbs") != 1
        or function.get("edges") != 0
        or not function.get("is-lineal")
        or function.get("stackframe") != 0
        or not isinstance(operations, list)
        or len(operations) != 2
    ):
        return None
    references = _references(binary)
    if references is None or any(entry < target < entry + 8 for target in references):
        return None
    original = bytearray()
    immediate = None
    cursor = entry
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            return None
        try:
            address = int(operation["addr"])
            size = int(operation["size"])
            raw = bytes.fromhex(str(operation["bytes"]))
        except (KeyError, TypeError, ValueError):
            return None
        try:
            actual = binary.read_bytes(address, 4)
        except Exception:
            return None
        if address != cursor or size != 4 or len(raw) != 4 or actual != raw:
            return None
        if index == 0:
            word = int.from_bytes(raw, "little")
            if word & 0xFFFFFF00 != 0xE3A00000:
                return None
            immediate = word & 0xFF
        elif raw != _A32_BX_LR or str(operation.get("type", "")).lower() != "ret":
            return None
        original.extend(raw)
        cursor += 4
    if immediate is None or cursor != entry + 8:
        return None
    return MachOA32Candidate(entry, entry + 4, immediate, bytes(original), image.runtime_bias)


def _branch(source: int, target: int) -> bytes | None:
    delta = target - (source + 8)
    if delta & 3 or not -(1 << 25) <= delta < (1 << 25):
        return None
    return struct.pack("<I", 0xEA000000 | ((delta >> 2) & 0xFFFFFF))


def build_vm_blob(cave: int, continuation: int, immediate: int, runtime_bias: int = 0) -> bytes:
    """Build a one-op A32 interpreter that preserves flags and caller ABI state."""
    if not 0 <= immediate <= 0xFF:
        raise ValueError("A32 preview immediate must fit imm8")
    words = [
        0xE10F3000,  # mrs r3, cpsr
        0xE59F1018,  # ldr r1, [pc, #24] -> pointer at +36
        0xE5D12000,  # ldrb r2, [r1]
        0xE3520001,  # cmp r2, #1
        0x1A000002,  # bne +8 -> udf at +32
        0xE5D10001,  # ldrb r0, [r1, #1]
        0xE128F003,  # msr cpsr_f, r3
    ]
    branch = _branch(cave + 28, continuation)
    if branch is None:
        raise ValueError("A32 continuation is outside B range")
    return (
        b"".join(struct.pack("<I", word) for word in words)
        + branch
        + b"\xf0\x00\xf0\xe7"
        + struct.pack("<I", cave + runtime_bias + _A32_BYTECODE_OFFSET)
        + bytes((1, immediate, 0, 0))
    )


def _references(binary: Any) -> set[int] | None:
    try:
        refs = binary.r2.cmdj("axlj")
    except Exception:
        return None
    if not isinstance(refs, list):
        return None
    targets: set[int] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            return None
        target = ref.get("to", ref.get("addr"))
        if not isinstance(target, int):
            return None
        targets.add(target)
    return targets


def find_cave(binary: Any, candidate: MachOA32Candidate, blob_size: int) -> tuple[int, int] | None:
    image = validate_target(binary)
    targets = _references(binary)
    if image is None or targets is None or not 0 < blob_size <= _MAX_CAVE_SIZE:
        return None
    candidates: list[tuple[int, int]] = []
    offset = 0
    while offset + 4 <= len(image.text_bytes):
        if image.text_bytes[offset : offset + 4] != _A32_NOP:
            offset += 4
            continue
        start = offset
        while offset + 4 <= len(image.text_bytes) and image.text_bytes[offset : offset + 4] == _A32_NOP:
            offset += 4
        address = image.text_address + start
        size = offset - start
        end = address + size
        if (
            size >= blob_size
            and not any(address <= target < end for target in targets)
            and _branch(candidate.entry, address) is not None
        ):
            candidates.append((address, size))
    return max(candidates, key=lambda item: (item[1], -item[0])) if candidates else None


def _rollback(binary: Any, entry: int, original_entry: bytes, cave: int, original_cave: bytes) -> None:
    errors: list[Exception] = []
    for address, original in ((entry, original_entry), (cave, original_cave)):
        try:
            written = binary.write_bytes(address, original)
            readback = binary.read_bytes(address, len(original))
            if not written or readback != original:
                errors.append(RuntimeError(f"rollback mismatch at 0x{address:x}"))
        except Exception as error:  # best effort must continue with the other site
            errors.append(error)
    if errors:
        logger.error("Mach-O A32 rollback incomplete at 0x%x (%d restoration errors)", entry, len(errors))
        raise RuntimeError("Mach-O A32 CodeVirtualization rollback verification failed") from errors[0]


def install(  # noqa: PLR0911
    binary: Any, candidate: MachOA32Candidate, expected_cave: int | None = None
) -> MachOA32Installation | None:
    current = find_candidate(binary, candidate.entry)
    if current != candidate:
        return None
    provisional = build_vm_blob(candidate.entry, candidate.continuation, candidate.immediate, candidate.runtime_bias)
    cave_range = find_cave(binary, candidate, len(provisional))
    if cave_range is None:
        return None
    cave, size = cave_range
    if expected_cave is not None and cave != expected_cave:
        return None
    blob = build_vm_blob(cave, candidate.continuation, candidate.immediate, candidate.runtime_bias)
    trampoline = _branch(candidate.entry, cave)
    if trampoline is None or size < len(blob):
        return None
    try:
        original_entry = binary.read_bytes(candidate.entry, 4)
        original_cave = binary.read_bytes(cave, len(blob))
    except Exception:
        return None
    if original_entry != candidate.original[:4] or original_cave != _A32_NOP * (len(blob) // 4):
        return None
    try:
        if not binary.write_bytes(cave, blob) or binary.read_bytes(cave, len(blob)) != blob:
            _rollback(binary, candidate.entry, original_entry, cave, original_cave)
            return None
        if not binary.write_bytes(candidate.entry, trampoline) or binary.read_bytes(candidate.entry, 4) != trampoline:
            _rollback(binary, candidate.entry, original_entry, cave, original_cave)
            return None
    except Exception:
        _rollback(binary, candidate.entry, original_entry, cave, original_cave)
        return None
    return MachOA32Installation(candidate.entry, cave, original_entry, original_cave, trampoline, blob)


def restore(binary: Any, installation: MachOA32Installation) -> None:
    """Restore and verify entry and cave independently."""
    _rollback(
        binary,
        installation.entry,
        installation.original_entry,
        installation.cave,
        installation.original_cave,
    )
