# ruff: noqa: PLR2004
"""Conservative loader, function, cave, and transaction contract for AArch64.

This target layer is intentionally separate from the x86-64 preview path.  It
accepts only PIE/ASLR images whose selected complete leaf function and NOP cave
are file-backed, executable, unreferenced at the cave, and free of loader fixup
or unwind records.  The paired VM emits only PC-relative code and data access.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, Final

from r2morph.mutations.code_virtualization_aarch64 import (
    AArch64Op,
    build_branch,
    build_vm_blob,
    decode_leaf_run,
)

logger = logging.getLogger(__name__)

_A64_NOP: Final = b"\x1f\x20\x03\xd5"
_A64_RET_X30: Final = b"\xc0\x03\x5f\xd6"
_A64_RET_WORD: Final = 0xD65F03C0
_PE_MACHINE_ARM64: Final = 0xAA64
_PE_OPTIONAL_MAGIC_PE32_PLUS: Final = 0x20B
_PE_DLL_DYNAMIC_BASE: Final = 0x0040
_PE_FILE_RELOCS_STRIPPED: Final = 0x0001
_PE_SECTION_EXECUTE: Final = 0x20000000
_PE_SECTION_WRITE: Final = 0x80000000
_PE_SECTION_CODE: Final = 0x00000020
_PE_DIRECTORY_EXCEPTION: Final = 3
_PE_DIRECTORY_SECURITY: Final = 4
_PE_DIRECTORY_RELOCATIONS: Final = 5
_MACHO_MAGIC_64_LE: Final = 0xFEEDFACF
_MACHO_CPU_TYPE_ARM64: Final = 0x0100000C
_MACHO_FILETYPE_EXECUTE: Final = 2
_MACHO_FLAG_PIE: Final = 0x00200000
_MACHO_LC_SEGMENT_64: Final = 0x19
_MACHO_LC_CODE_SIGNATURE: Final = 0x1D
_MACHO_MIN_COMMANDS: Final = 1
_MACHO_MAX_COMMANDS: Final = 4096
_MACHO_MAX_CAVE_SIZE: Final = 0x10000


@dataclass(frozen=True, slots=True)
class _Section:
    name: str
    address: int
    virtual_size: int
    raw_size: int
    file_offset: int
    flags: int


@dataclass(frozen=True, slots=True)
class AArch64TargetImage:
    """Validated executable text mapping for a PE or Mach-O ARM64 image."""

    format: str
    text_address: int
    text_size: int
    text_offset: int
    text_bytes: bytes
    relocation_sites: frozenset[int]


@dataclass(frozen=True, slots=True)
class AArch64LeafCandidate:
    """A complete, lineal function whose only machine-visible result is W0."""

    entry: int
    continuation: int
    original_bytes: bytes
    ops: tuple[AArch64Op, ...]


@dataclass(frozen=True, slots=True)
class AArch64Installation:
    """Addresses and bytes written after a verified transaction."""

    entry: int
    cave: int
    continuation: int
    trampoline: bytes
    blob: bytes
    original_entry: bytes
    cave_original: bytes


def _read_file(binary: Any) -> bytes | None:
    try:
        path = Path(binary.path)
        data = path.read_bytes()
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    return data if data else None


def _read_relocations(data: bytes, sections: list[_Section], rva: int, size: int) -> set[int] | None:
    if not rva and not size:
        return set()
    if not rva or size < 8:
        return None
    offset = _pe_rva_offset(sections, rva, size)
    if offset is None or offset + size > len(data):
        return None
    sites: set[int] = set()
    cursor = offset
    end = offset + size
    while cursor < end:
        if cursor + 8 > end:
            return None
        page_rva, block_size = struct.unpack_from("<II", data, cursor)
        if block_size < 8 or block_size & 1 or cursor + block_size > end:
            return None
        for entry_offset in range(cursor + 8, cursor + block_size, 2):
            entry = struct.unpack_from("<H", data, entry_offset)[0]
            reloc_type, target_offset = entry >> 12, entry & 0xFFF
            if reloc_type:
                sites.add(page_rva + target_offset)
        cursor += block_size
    return sites if cursor == end else None


def _pe_rva_offset(sections: list[_Section], rva: int, size: int = 1) -> int | None:
    for section in sections:
        if section.address <= rva and rva + size <= section.address + section.raw_size:
            return section.file_offset + rva - section.address
    return None


def _parse_pe(data: bytes, binary: Any) -> AArch64TargetImage | None:  # noqa: PLR0911, PLR0912, PLR0915
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\0\0":
        return None
    machine, count, _timestamp, _symbols, _symbol_count, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    if machine != _PE_MACHINE_ARM64 or not 1 <= count <= 96 or characteristics & _PE_FILE_RELOCS_STRIPPED:
        return None
    optional_offset = pe_offset + 24
    if optional_size < 240 or optional_offset + optional_size > len(data):
        return None
    optional = data[optional_offset : optional_offset + optional_size]
    if struct.unpack_from("<H", optional)[0] != _PE_OPTIONAL_MAGIC_PE32_PLUS:
        return None
    image_base = struct.unpack_from("<Q", optional, 24)[0]
    dll_characteristics = struct.unpack_from("<H", optional, 70)[0]
    if not dll_characteristics & _PE_DLL_DYNAMIC_BASE:
        return None
    image_size = struct.unpack_from("<I", optional, 56)[0]
    if not image_base or image_base + image_size > 1 << 64:
        return None
    directory_count = struct.unpack_from("<I", optional, 108)[0]
    if directory_count < 16 or optional_size < 112 + directory_count * 8:
        return None
    directories = [struct.unpack_from("<II", optional, 112 + index * 8) for index in range(directory_count)]
    security_rva, security_size = directories[_PE_DIRECTORY_SECURITY]
    exception_rva, exception_size = directories[_PE_DIRECTORY_EXCEPTION]
    if security_rva or security_size or exception_rva or exception_size:
        return None

    section_table = optional_offset + optional_size
    table_end = section_table + count * 40
    if table_end > len(data):
        return None
    sections: list[_Section] = []
    occupied_raw: list[tuple[int, int]] = []
    occupied_virtual: list[tuple[int, int]] = []
    for index in range(count):
        base = section_table + index * 40
        name_bytes = data[base : base + 8].split(b"\0", 1)[0]
        try:
            name = name_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        virtual_size, address, raw_size, file_offset = struct.unpack_from("<IIII", data, base + 8)
        flags = struct.unpack_from("<I", data, base + 36)[0]
        if raw_size and (
            file_offset < table_end
            or file_offset + raw_size > len(data)
            or address + max(virtual_size, raw_size) > image_size
        ):
            return None
        if raw_size:
            occupied_raw.append((address, address + raw_size))
            occupied_virtual.append((address, address + max(virtual_size, raw_size)))
        sections.append(_Section(name, address, virtual_size, raw_size, file_offset, flags))
    occupied_raw.sort()
    occupied_virtual.sort()
    if any(left[1] > right[0] for left, right in pairwise(occupied_raw)) or any(
        left[1] > right[0] for left, right in pairwise(occupied_virtual)
    ):
        return None
    if any(section.name in {".pdata", ".xdata"} for section in sections):
        return None
    text_sections = [section for section in sections if section.name == ".text"]
    if len(text_sections) != 1:
        return None
    text = text_sections[0]
    if (
        not text.raw_size
        or not text.flags & _PE_SECTION_CODE
        or not text.flags & _PE_SECTION_EXECUTE
        or text.flags & _PE_SECTION_WRITE
        or text.virtual_size <= 0
    ):
        return None
    text_size = min(text.virtual_size, text.raw_size)
    text_bytes = data[text.file_offset : text.file_offset + text_size]
    reloc_rva, reloc_size = directories[_PE_DIRECTORY_RELOCATIONS]
    relocations = _read_relocations(data, sections, reloc_rva, reloc_size)
    if relocations is None:
        return None
    # radare2 may expose PE section addresses as RVAs or preferred VAs. Keep
    # all mutation addresses in its reported domain, but verify that the bias
    # is either zero or the PE ImageBase and that the section maps to its RVA.
    try:
        arch = binary.get_arch_info()
        r2_image = binary.r2.cmdj("ij")
        r2_sections: Any = binary.r2.cmdj("iSj")
        r2_binary = r2_image["bin"]
        r2_base = int(r2_binary["baddr"])
    except Exception:
        return None
    if (
        str(arch.get("format", "")).lower() not in {"pe32+", "pe"}
        or arch.get("bits") != 64
        or str(arch.get("arch", "")).lower() not in {"arm", "arm64", "aarch64"}
        or str(arch.get("machine", "")).upper() not in {"ARM64", "AARCH64"}
        or r2_base not in {0, image_base}
        or not isinstance(r2_sections, list)
    ):
        return None
    mapped_text = None
    for section in r2_sections:
        if not isinstance(section, dict) or section.get("name") != ".text":
            continue
        try:
            section_vaddr, section_paddr, section_size = (int(section[key]) for key in ("vaddr", "paddr", "size"))
        except (KeyError, TypeError, ValueError):
            return None
        if section_vaddr - r2_base == text.address and section_paddr == text.file_offset and section_size >= text_size:
            mapped_text = section_vaddr
            break
    if mapped_text is None:
        return None
    try:
        if binary.read_bytes(mapped_text, text_size) != text_bytes:
            return None
    except Exception:
        return None
    mapped_relocations = frozenset(site + r2_base for site in relocations)
    return AArch64TargetImage("PE", mapped_text, text_size, text.file_offset, text_bytes, mapped_relocations)


def _parse_macho(data: bytes, binary: Any) -> AArch64TargetImage | None:  # noqa: PLR0911, PLR0912, PLR0915
    if len(data) < 32:
        return None
    magic, cpu_type, _subtype, file_type, command_count, command_bytes, flags, _reserved = struct.unpack_from(
        "<IiiIIIII", data
    )
    commands_end = 32 + command_bytes
    if (
        magic != _MACHO_MAGIC_64_LE
        or cpu_type != _MACHO_CPU_TYPE_ARM64
        or file_type != _MACHO_FILETYPE_EXECUTE
        or not flags & _MACHO_FLAG_PIE
        or not _MACHO_MIN_COMMANDS <= command_count <= _MACHO_MAX_COMMANDS
        or command_count * 8 > command_bytes
        or commands_end > len(data)
    ):
        return None

    cursor = 32
    text_segment: tuple[int, int, int] | None = None
    text_section: tuple[int, int, int, int] | None = None
    forbidden_sections = {b"__unwind_info", b"__eh_frame", b"__compact_unwind"}
    for _ in range(command_count):
        if cursor + 8 > commands_end:
            return None
        command, command_size = struct.unpack_from("<II", data, cursor)
        if command_size < 8 or cursor + command_size > commands_end:
            return None
        if command == _MACHO_LC_CODE_SIGNATURE:
            return None
        if command == _MACHO_LC_SEGMENT_64:
            if command_size < 72:
                return None
            segment_name, vmaddr, vmsize, file_offset, file_size, _maxprot, initprot, section_count = (
                struct.unpack_from("<16sQQQQiiI", data, cursor + 8)
            )
            if command_size < 72 + section_count * 80:
                return None
            segment_name = segment_name.split(b"\0", 1)[0]
            for index in range(section_count):
                section_offset = cursor + 72 + index * 80
                section_name, section_segment, address, size, offset, _align, relocation_offset, relocation_count = (
                    struct.unpack_from("<16s16sQQIIII", data, section_offset)
                )
                section_name = section_name.split(b"\0", 1)[0]
                section_segment = section_segment.split(b"\0", 1)[0]
                if section_name in forbidden_sections:
                    return None
                if section_name != b"__text":
                    continue
                if (
                    segment_name != b"__TEXT"
                    or section_segment != b"__TEXT"
                    or text_section is not None
                    or relocation_count
                    or address < vmaddr
                    or not size
                    or offset < file_offset
                    or offset + size > file_offset + file_size
                    or offset + size > len(data)
                    or address + size > vmaddr + vmsize
                ):
                    return None
                text_section = (address, size, offset, relocation_offset)
            if segment_name == b"__TEXT":
                if (
                    text_segment is not None
                    or file_offset != 0
                    or vmsize < file_size
                    or file_size > len(data)
                    or not initprot & 0x4
                    or initprot & 0x2
                    or vmaddr + vmsize > 1 << 64
                ):
                    return None
                text_segment = (vmaddr, vmsize, file_size)
        cursor += command_size
    if cursor != commands_end or text_segment is None or text_section is None:
        return None
    section_address, section_size, section_offset, _reloc_offset = text_section
    segment_vmaddr, segment_vmsize, segment_file_size = text_segment
    if (
        section_address + section_size > segment_vmaddr + segment_vmsize
        or section_offset + section_size > segment_file_size
    ):
        return None

    # r2 presents Mach-O addresses relative to its selected image base.  Match
    # the exact physical section so mutations can safely use its address space.
    try:
        sections = binary.r2.cmdj("iSj")
        arch = binary.get_arch_info()
    except Exception:
        return None
    if not isinstance(sections, list) or str(arch.get("format", "")).lower() not in {
        "mach-o",
        "macho",
        "mach064",
    }:
        return None
    r2_address = None
    for section in sections:
        if not isinstance(section, dict) or not str(section.get("name", "")).endswith("__text"):
            continue
        try:
            section_vaddr, section_paddr, section_vsize = (int(section[key]) for key in ("vaddr", "paddr", "size"))
        except (KeyError, TypeError, ValueError):
            return None
        if section_paddr == section_offset and section_vsize == section_size:
            r2_address = section_vaddr
            break
    if r2_address is None:
        return None
    content = data[section_offset : section_offset + section_size]
    try:
        mapped = binary.read_bytes(r2_address, section_size)
    except Exception:
        return None
    if mapped != content:
        return None
    return AArch64TargetImage("Mach-O", r2_address, section_size, section_offset, content, frozenset())


def validate_target_image(binary: Any) -> AArch64TargetImage | None:
    """Validate a dynamic-base PE ARM64 or PIE Mach-O ARM64 image."""
    data = _read_file(binary)
    if data is None:
        return None
    if data.startswith(b"MZ"):
        return _parse_pe(data, binary)
    return _parse_macho(data, binary)


def find_complete_leaf_candidate(binary: Any, entry: int) -> AArch64LeafCandidate | None:  # noqa: PLR0911, PLR0912
    """Prove that ``entry`` is a whole single-block leaf function ending in RET."""
    image = validate_target_image(binary)
    if image is None or not image.text_address <= entry < image.text_address + image.text_size or entry & 3:
        return None
    try:
        functions = binary.r2.cmdj(f"afij @ 0x{entry:x}")
        disassembly = binary.r2.cmdj(f"pdfj @ 0x{entry:x}")
    except Exception:
        return None
    if not isinstance(functions, list) or len(functions) != 1 or not isinstance(disassembly, dict):
        return None
    function = functions[0]
    operations = disassembly.get("ops")
    try:
        function_start = int(function["addr"])
        function_size = int(function["size"])
        block_count = int(function["nbbs"])
        instruction_count = int(function["ninstrs"])
        disasm_start = int(disassembly["addr"])
        disasm_size = int(disassembly["size"])
    except (KeyError, TypeError, ValueError):
        return None
    if (
        function_start != entry
        or disasm_start != entry
        or str(function.get("type", "")).lower() != "fcn"
        or block_count != 1
        or not function.get("is-lineal", False)
        or function.get("stackframe") != 0
        or function.get("edges") != 0
        or int(function.get("bits", 0)) != 64
        or not isinstance(operations, list)
        or instruction_count != len(operations)
        or len(operations) < 3
        or len(operations) > 65
        or function_size != len(operations) * 4
        or disasm_size != function_size
    ):
        return None
    words: list[int] = []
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
        if address != cursor or size != 4 or len(raw) != 4:
            return None
        try:
            actual = binary.read_bytes(address, 4)
        except Exception:
            return None
        if actual != raw:
            return None
        if index == len(operations) - 1:
            if int.from_bytes(raw, "little") != _A64_RET_WORD or str(operation.get("type", "")).lower() != "ret":
                return None
        else:
            words.append(int.from_bytes(raw, "little"))
        cursor += 4
    ops = decode_leaf_run(words, _A64_RET_WORD)
    if ops is None or cursor != entry + function_size:
        return None
    original_bytes = b"".join(struct.pack("<I", word) for word in words)
    return AArch64LeafCandidate(entry, entry + len(original_bytes), original_bytes, tuple(ops))


def _find_cave(
    binary: Any,
    image: AArch64TargetImage,
    required_size: int,
    entry: int | None = None,
) -> tuple[int, int] | None:
    if required_size <= 0 or required_size > _MACHO_MAX_CAVE_SIZE:
        return None
    try:
        references = binary.r2.cmdj("axlj")
    except Exception:
        return None
    if not isinstance(references, list):
        return None
    targets: set[int] = set()
    for reference in references:
        if not isinstance(reference, dict):
            return None
        target = reference.get("to", reference.get("addr"))
        if not isinstance(target, int):
            return None
        targets.add(target)

    content = image.text_bytes
    caves: list[tuple[int, int]] = []
    index = 4
    while index + 4 <= len(content):
        if content[index - 4 : index] != _A64_RET_X30 or content[index : index + 4] != _A64_NOP:
            index += 4
            continue
        start = index
        while (
            index + 4 <= len(content)
            and content[index : index + 4] == _A64_NOP
            and index - start < _MACHO_MAX_CAVE_SIZE
        ):
            index += 4
        address = image.text_address + start
        size = index - start
        end = address + size
        if (
            size >= required_size
            and not any(address <= target < end for target in targets)
            and not any(site < end and site + 8 > address for site in image.relocation_sites)
        ):
            if entry is not None:
                try:
                    build_branch(entry, address)
                except ValueError:
                    continue
            caves.append((address, size))
    return max(caves, key=lambda cave: (cave[1], -cave[0])) if caves else None


def predict_cave(binary: Any, candidate: AArch64LeafCandidate, blob_size: int) -> tuple[int, int] | None:
    """Find a currently valid, reachable ARM64 cave for a candidate and blob size."""
    image = validate_target_image(binary)
    if image is None:
        return None
    return _find_cave(binary, image, blob_size, candidate.entry)


def _install_preview(  # noqa: PLR0911, PLR0912
    binary: Any,
    candidate: AArch64LeafCandidate,
    blob: bytes,
    *,
    expected_cave: int | None = None,
) -> AArch64Installation | None:
    """Install the VM blob and trampoline with read-back verified rollback."""
    if not blob or len(candidate.original_bytes) < 8 or len(candidate.original_bytes) & 3:
        return None
    image = validate_target_image(binary)
    if image is None:
        return None
    cave = _find_cave(binary, image, len(blob), candidate.entry)
    if cave is None:
        return None
    cave_address, cave_size = cave
    if expected_cave is not None and cave_address != expected_cave:
        return None
    if blob != build_vm_blob(list(candidate.ops), cave_address, candidate.continuation):
        return None
    if candidate.entry & 3 or cave_address & 3:
        return None
    try:
        trampoline_head = build_branch(candidate.entry, cave_address)
    except ValueError:
        return None
    trampoline = trampoline_head + _A64_NOP * ((len(candidate.original_bytes) - 4) // 4)
    if len(trampoline) != len(candidate.original_bytes):
        return None
    if any(site < candidate.continuation and site + 8 > candidate.entry for site in image.relocation_sites):
        return None
    if any(cave_address <= site < cave_address + len(blob) for site in image.relocation_sites):
        return None
    try:
        original_entry = binary.read_bytes(candidate.entry, len(candidate.original_bytes))
        cave_before = binary.read_bytes(cave_address, len(blob))
    except Exception:
        return None
    expected_nops = _A64_NOP * (len(blob) // len(_A64_NOP))
    if original_entry != candidate.original_bytes or cave_size < len(blob) or cave_before != expected_nops:
        return None

    try:
        cave_written = binary.write_bytes(cave_address, blob)
        if not cave_written or binary.read_bytes(cave_address, len(blob)) != blob:
            _restore(binary, candidate.entry, original_entry, cave_address, cave_before)
            return None
        entry_written = binary.write_bytes(candidate.entry, trampoline)
        if not entry_written or binary.read_bytes(candidate.entry, len(trampoline)) != trampoline:
            _restore(binary, candidate.entry, original_entry, cave_address, cave_before)
            return None
    except Exception:
        _restore(binary, candidate.entry, original_entry, cave_address, cave_before)
        return None
    return AArch64Installation(
        candidate.entry,
        cave_address,
        candidate.continuation,
        trampoline,
        blob,
        original_entry,
        cave_before,
    )


def build_and_install_candidate(binary: Any, candidate: AArch64LeafCandidate) -> AArch64Installation | None:
    """Build the position-independent VM for the predicted cave and install it."""
    current_candidate = find_complete_leaf_candidate(binary, candidate.entry)
    if current_candidate != candidate:
        return None
    provisional = build_vm_blob(list(candidate.ops), candidate.entry, candidate.continuation)
    cave = predict_cave(binary, candidate, len(provisional))
    if cave is None:
        return None
    cave_address, _cave_size = cave
    blob = build_vm_blob(list(candidate.ops), cave_address, candidate.continuation)
    return _install_preview(binary, candidate, blob, expected_cave=cave_address)


def _restore(binary: Any, entry: int, original_entry: bytes, cave: int, cave_before: bytes) -> None:
    """Restore and verify both mutation sites, raising if rollback is incomplete."""
    try:
        entry_written = binary.write_bytes(entry, original_entry)
        cave_written = binary.write_bytes(cave, cave_before)
        entry_ok = entry_written and binary.read_bytes(entry, len(original_entry)) == original_entry
        cave_ok = cave_written and binary.read_bytes(cave, len(cave_before)) == cave_before
    except Exception as error:
        logger.exception("AArch64 CodeVirtualization rollback verification failed at 0x%x", entry)
        raise RuntimeError("AArch64 CodeVirtualization rollback verification failed") from error
    if not entry_ok or not cave_ok:
        raise RuntimeError("AArch64 CodeVirtualization rollback verification failed")


def restore_installation(binary: Any, installation: AArch64Installation) -> None:
    """Restore and verify both sites after a pass-level validation rejection."""
    _restore(
        binary,
        installation.entry,
        installation.original_entry,
        installation.cave,
        installation.cave_original,
    )
