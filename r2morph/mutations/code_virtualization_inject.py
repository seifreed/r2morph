"""
radare2-native executable-region injection for code virtualization.

Places a generated VM interpreter blob into an ELF64 binary. When the last
executable load reaches the end of the file, the injector extends that existing
load; otherwise it relocates the program-header table into the first of several
adjacent read/execute loads above every existing segment. The VM still sees one
contiguous address range, while a static tool does not receive one large
standalone executable container by default.
ET_EXEC and ET_DYN images take the identical path.

A typical image leaves no slack after its program-header table (``.gnu.hash``
starts immediately behind it), so the table cannot simply grow in place: the
whole table is copied into the appended region and grown there. Keeping the
relocated table *inside* a load segment is what preserves
``AT_PHDR`` - the kernel derives it from whichever ``PT_LOAD`` contains
``e_phoff`` - which static-PIE startup depends on. A ``PT_PHDR`` entry, when
present, is retargeted at the relocated table so a dynamic loader still
computes the right load bias.

All reads and writes go through the binary's radare2 session - r2 owns the
file layout, so the trampoline (a normal virtual-address write) and the
appended segment stay consistent and survive ``save``.

The injector refuses (returns ``None``) for a binary whose geometry it cannot
describe: non-ELF64, an unexpected program-header entry size, a missing
program-header table, no executable ``PT_LOAD`` to anchor r2's address space
against, or a program-header count already at the growth cap. A refused
injection leaves the binary untouched.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any

from r2morph.mutations.base import MutationRollbackError
from r2morph.platform.elf_unwind import _PT_GNU_EH_FRAME

logger = logging.getLogger(__name__)

_ELF64_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELF64_HEADER_SIZE = 0x40
# ELF64 header field offsets.
_E_PHOFF = 0x20
_E_PHENTSIZE = 0x36
_E_PHNUM = 0x38
# ELF64 program-header entry size and field offsets relative to the entry start.
_PHDR_ENTRY_SIZE = 0x38
_P_TYPE = 0x00
_P_FLAGS = 0x04
_P_OFFSET = 0x08
_P_VADDR = 0x10
_P_PADDR = 0x18
_P_FILESZ = 0x20
_P_MEMSZ = 0x28
_P_ALIGN = 0x30
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_NOTE = 4
_PT_PHDR = 6
_PF_X = 0x1
_PF_R = 0x4
# Segment alignment. Both the appended file offset and the new virtual address
# are rounded to it, which satisfies the loader's `p_offset == p_vaddr (mod
# p_align)` congruence requirement trivially; a violating segment would be
# mapped from the wrong file offset.
_SEGMENT_ALIGN = 0x1000
# Each injection adds up to this many executable fragments. The first fragment
# also maps the relocated program-header table, so no standalone metadata load
# is needed.
# Refuse before the program-header table or its reserved file window can overflow.
_MAX_PHDR_ENTRIES = 128
_MAX_RX_FRAGMENTS = 8
_MIN_NOTE_ENTRIES = 2
_PHDR_TABLE_ALIGNMENT = 8
_PHDR_RESERVE_SIZE = ((_MAX_PHDR_ENTRIES * _PHDR_ENTRY_SIZE + _SEGMENT_ALIGN - 1) // _SEGMENT_ALIGN) * _SEGMENT_ALIGN
_MIN_FRAGMENT_PAGES = 2
_FRAGMENT_PAGE_VARIANTS = 4
_MAX_INLINE_TAIL_GAP = 1 << 20
_EH_FRAME_BASE_BYTES = 12
_EH_FRAME_HEADER_BYTES = 20
_EH_FRAME_ALIGNMENT = 4
_DW_EH_PE_PCREL_SDATA4 = 0x1B
_S_DATA4_BYTES = 4

# r2 truncates a single command past its line buffer (~4 KiB), so each `wx`/`p8`
# carries at most this many bytes (2x hex chars); larger blobs are chunked. A VM
# blob with nesting easily exceeds one buffer, so an unchunked write silently
# corrupted the tail and the injection's read-back rejected it.
_IO_CHUNK = 1024

# Strict bounds for the opt-in PE32+ fixed-base preview path.
_PE_DOS_MAGIC = b"MZ"
_PE_SIGNATURE = b"PE\0\0"
_PE_MACHINE_AMD64 = 0x8664
_PE_OPTIONAL_MAGIC_PE32_PLUS = 0x20B
_PE_FILE_RELOCS_STRIPPED = 0x0001
_PE_DLL_DYNAMIC_BASE = 0x0040
_PE_DIRECTORY_RELOCATIONS = 5
_PE_DIRECTORY_EXCEPTION = 3
_PE_SECTION_EXECUTE = 0x20000000
_PE_SECTION_HEADER_SIZE = 40
_PE_MAX_SECTIONS = 96
_PE_MAX_CAVE_SIZE = 1 << 20
_PE_DOS_HEADER_SIZE = 0x40
_PE_COFF_HEADER_SIZE = 24
_PE_OPTIONAL_HEADER_MIN_SIZE = 112
_PE_ADDRESS_BITS = 64
_MACHO_MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
_MACHO_CPU_TYPE_X86_64 = 0x01000007
_MACHO_FILETYPE_EXECUTE = 2
_MACHO_FLAG_PIE = 0x00200000
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_LC_CODE_SIGNATURE = 0x1D
_MACHO_LOAD_COMMAND_HEADER_SIZE = 8
_MACHO_HEADER_64_SIZE = 32
_MACHO_SEGMENT_64_SIZE = 72
_MACHO_SECTION_64_SIZE = 80
_MACHO_MAX_COMMANDS = 4096
_MACHO_MAX_COMMAND_BYTES = 1 << 20
_MACHO_MAX_CAVE_SIZE = 1 << 20
_MACHO_NOP_OPCODE = 0x90
_MACHO_RET_OPCODE = 0xC3
_MACHO_MIN_CAVE_SIZE = 128


def _read_physical(binary: Any, offset: int, size: int) -> bytes:
    """Read raw file bytes through r2 (physical addressing)."""
    binary.r2.cmd("e io.va=0")
    try:
        out = bytearray()
        for pos in range(0, size, _IO_CHUNK):
            hexout = binary.r2.cmd(f"p8 {min(_IO_CHUNK, size - pos)} @ {offset + pos}").strip()
            if hexout:
                out += bytes.fromhex(hexout)
    finally:
        binary.r2.cmd("e io.va=1")
    return bytes(out)


def _write_physical(binary: Any, offset: int, data: bytes) -> None:
    """Write raw file bytes through r2 (physical addressing, grows file)."""
    binary.r2.cmd("e io.va=0")
    try:
        for pos in range(0, len(data), _IO_CHUNK):
            chunk = data[pos : pos + _IO_CHUNK]
            binary.r2.cmd(f"wx {chunk.hex()} @ {offset + pos}")
    finally:
        binary.r2.cmd("e io.va=1")


class ELFInjectionTransaction:
    """Record and verify ELF image writes, restoring all touched ranges on failure."""

    def __init__(self, binary: Any) -> None:
        self.binary = binary
        binary_path = getattr(binary, "path", None)
        if binary_path is None:
            raise ValueError("ELF injection requires a backing file for verified rollback")
        self.path = Path(binary_path)
        self.original_size = self.path.stat().st_size
        self._writes: list[tuple[int, bytes, bytes]] = []
        self._virtual_writes: list[tuple[int, bytes, bytes]] = []
        self._original_segments: list[tuple[int, bytes]] = []
        self._covered: list[tuple[int, int]] = []
        self._closed = False

    def _read_file(self, offset: int, size: int) -> bytes:
        with self.path.open("rb") as source:
            source.seek(offset)
            return source.read(size)

    def _capture_original(self, offset: int, size: int) -> None:
        start = max(0, offset)
        end = min(offset + size, self.original_size)
        if start >= end:
            return

        cursor = start
        for covered_start, covered_end in self._covered:
            if covered_end <= cursor:
                continue
            if covered_start >= end:
                break
            if covered_start > cursor:
                stop = min(covered_start, end)
                original = self._read_file(cursor, stop - cursor)
                if len(original) != stop - cursor:
                    raise OSError(f"Could not checkpoint ELF bytes at file offset 0x{cursor:x}")
                self._original_segments.append((cursor, original))
            cursor = max(cursor, covered_end)
            if cursor >= end:
                break
        if cursor < end:
            original = self._read_file(cursor, end - cursor)
            if len(original) != end - cursor:
                raise OSError(f"Could not checkpoint ELF bytes at file offset 0x{cursor:x}")
            self._original_segments.append((cursor, original))

        merged: list[tuple[int, int]] = []
        for left, right in sorted([*self._covered, (start, end)]):
            if merged and left <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], right))
            else:
                merged.append((left, right))
        self._covered = merged

    def write(self, offset: int, data: bytes) -> None:
        """Capture preimage, write a physical range, and verify exact readback."""
        if self._closed:
            raise RuntimeError("ELF injection transaction is already closed")
        if offset < 0 or not data:
            raise ValueError("ELF injection writes require a non-negative offset and non-empty data")
        current_size = self.path.stat().st_size
        existing_size = max(0, min(len(data), current_size - offset))
        before = self._read_file(offset, existing_size)
        if len(before) != existing_size:
            raise OSError(f"Could not checkpoint ELF bytes at file offset 0x{offset:x}")
        self._capture_original(offset, len(data))
        self._writes.append((offset, before, bytes(data)))
        _write_physical(self.binary, offset, data)
        if _read_physical(self.binary, offset, len(data)) != data or self._read_file(offset, len(data)) != data:
            raise OSError(f"ELF injection write readback mismatch at file offset 0x{offset:x}")

    def write_virtual(self, address: int, data: bytes) -> None:
        """Capture, write, and verify a virtual-address mutation in the image."""
        if self._closed:
            raise RuntimeError("ELF injection transaction is already closed")
        before = self.binary.read_bytes(address, len(data))
        if len(before) != len(data):
            raise OSError(f"Could not checkpoint ELF bytes at virtual address 0x{address:x}")
        self._virtual_writes.append((address, bytes(before), bytes(data)))
        written = self.binary.write_bytes(address, data)
        if not written or self.binary.read_bytes(address, len(data)) != data:
            raise OSError(f"ELF injection virtual write readback mismatch at 0x{address:x}")

    def verify(self) -> bool:
        """Verify every injection write after all program-header edits complete."""
        for index, (offset, _before, expected) in enumerate(self._writes):
            remaining = [(offset, expected)]
            for later_offset, _later_before, later_expected in self._writes[index + 1 :]:
                later_end = later_offset + len(later_expected)
                next_remaining: list[tuple[int, bytes]] = []
                for segment_offset, segment in remaining:
                    segment_end = segment_offset + len(segment)
                    if later_end <= segment_offset or later_offset >= segment_end:
                        next_remaining.append((segment_offset, segment))
                        continue
                    if segment_offset < later_offset:
                        next_remaining.append((segment_offset, segment[: later_offset - segment_offset]))
                    if later_end < segment_end:
                        suffix_start = later_end - segment_offset
                        next_remaining.append((later_end, segment[suffix_start:]))
                remaining = next_remaining
            for segment_offset, segment in remaining:
                if (
                    _read_physical(self.binary, segment_offset, len(segment)) != segment
                    or self._read_file(segment_offset, len(segment)) != segment
                ):
                    return False
        return all(
            self.binary.read_bytes(address, len(expected)) == expected
            for address, _before, expected in self._virtual_writes
        )

    def rollback(self) -> None:  # noqa: PLR0912
        """Restore all journaled ranges and the original file length, then verify."""
        if self._closed:
            return
        failures: list[Exception] = []
        for address, before, _expected in reversed(self._virtual_writes):
            try:
                self.binary.write_bytes(address, before)
            except Exception as error:
                failures.append(error)
        for offset, before, _expected in reversed(self._writes):
            if not before:
                continue
            try:
                _write_physical(self.binary, offset, before)
            except Exception as error:
                failures.append(error)
        try:
            with self.path.open("r+b") as output:
                output.truncate(self.original_size)
        except Exception as error:
            failures.append(error)
        reload_binary = getattr(self.binary, "reload", None)
        if callable(reload_binary):
            try:
                reload_binary()
            except Exception as error:
                failures.append(error)
        for address, before, _expected in self._virtual_writes:
            try:
                if self.binary.read_bytes(address, len(before)) != before:
                    raise OSError(f"ELF injection virtual rollback mismatch at 0x{address:x}")
            except Exception as error:
                failures.append(error)
        try:
            if self.path.stat().st_size != self.original_size:
                raise OSError("ELF injection rollback did not restore the original file length")
            for offset, original in self._original_segments:
                if self._read_file(offset, len(original)) != original:
                    raise OSError(f"ELF injection rollback file mismatch at 0x{offset:x}")
                if _read_physical(self.binary, offset, len(original)) != original:
                    raise OSError(f"ELF injection rollback readback mismatch at 0x{offset:x}")
        except Exception as error:
            failures.append(error)
        self._closed = True
        if failures:
            raise MutationRollbackError("ELF CodeVirtualization rollback could not be verified") from failures[0]

    def commit(self) -> None:
        self._closed = True


def _write_injection(binary: Any, offset: int, data: bytes, journal: ELFInjectionTransaction | None) -> None:
    if journal is None:
        _write_physical(binary, offset, data)
    else:
        journal.write(offset, data)


def _file_size(binary: Any) -> int:
    info = binary.r2.cmdj("ij") or {}
    size = info.get("core", {}).get("size")
    return int(size) if size else 0


def _r2_segment_vaddr(binary: Any, paddr: int) -> int | None:
    """Map a file offset to r2's load address for that executable segment.

    r2 may rebase a binary (it reports the entrypoint and instruction
    addresses in this space), so blob/trampoline math must be expressed in
    r2's vaddr space, not in the on-disk ``p_vaddr`` space.
    """
    segments = binary.r2.cmdj("iSSj") or []
    for segment in segments:
        if segment.get("paddr") == paddr and "x" in segment.get("perm", ""):
            vaddr = segment.get("vaddr")
            return int(vaddr) if vaddr is not None else None
    return None


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _metadata_offset(blob_vaddr: int, blob_size: int) -> int:
    """Place unwind metadata at an aligned absolute virtual address."""
    return _align_up(blob_vaddr + blob_size, _EH_FRAME_ALIGNMENT) - blob_vaddr


@dataclass(frozen=True)
class _Load:
    """One ``PT_LOAD`` entry of the on-disk program-header table."""

    index: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int


@dataclass(frozen=True)
class _Placement:
    """Where the next relocated table and fragmented blob land.

    Every field is derived from file size and header geometry alone - never
    from the blob - so :func:`predict_blob_vaddr` and :func:`inject_blob`
    compute an identical placement for the same binary.
    """

    file_size: int
    append_offset: int
    segment_vaddr: int
    blob_offset: int
    blob_segment_vaddr: int
    blob_vaddr: int
    e_phoff: int
    e_phnum: int
    table: bytes
    inline_load_index: int | None = None
    replacement_load_index: int | None = None


def _phdr_table_geometry(header: bytes) -> tuple[int, int] | None:
    """``(e_phoff, e_phnum)`` of a growable ELF64 program-header table."""
    if len(header) < _ELF64_HEADER_SIZE or header[:4] != _ELF64_MAGIC or header[4] != _ELFCLASS64:
        return None
    e_phoff = struct.unpack_from("<Q", header, _E_PHOFF)[0]
    e_phentsize = struct.unpack_from("<H", header, _E_PHENTSIZE)[0]
    e_phnum = struct.unpack_from("<H", header, _E_PHNUM)[0]
    if e_phoff == 0 or e_phnum == 0 or e_phentsize != _PHDR_ENTRY_SIZE:
        return None
    growth_headroom = _MAX_RX_FRAGMENTS
    if e_phnum + growth_headroom > _MAX_PHDR_ENTRIES:
        logger.debug(
            "Program-header table holds %d entries without %d-entry fragmentation headroom (cap %d); skipping",
            e_phnum,
            growth_headroom,
            _MAX_PHDR_ENTRIES,
        )
        return None
    return e_phoff, e_phnum


def _parse_loads(table: bytes, e_phnum: int) -> list[_Load]:
    """Every ``PT_LOAD`` entry of a program-header table, in table order."""
    loads: list[_Load] = []
    for index in range(e_phnum):
        base = index * _PHDR_ENTRY_SIZE
        p_type, p_flags = struct.unpack_from("<II", table, base + _P_TYPE)
        if p_type != _PT_LOAD:
            continue
        loads.append(
            _Load(
                index=index,
                offset=struct.unpack_from("<Q", table, base + _P_OFFSET)[0],
                vaddr=struct.unpack_from("<Q", table, base + _P_VADDR)[0],
                filesz=struct.unpack_from("<Q", table, base + _P_FILESZ)[0],
                memsz=struct.unpack_from("<Q", table, base + _P_MEMSZ)[0],
                flags=p_flags,
            )
        )
    return loads


def _has_phdr_interpreter(table: bytes, e_phnum: int) -> bool:
    types = {struct.unpack_from("<I", table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] for index in range(e_phnum)}
    return _PT_PHDR in types and _PT_INTERP in types


def _has_dynamic_image(table: bytes, e_phnum: int) -> bool:
    types = {struct.unpack_from("<I", table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] for index in range(e_phnum)}
    return _PT_INTERP in types and _PT_DYNAMIC in types


def _has_dynamic_loader_relocation_hazard(table: bytes, e_phnum: int) -> bool:
    """Whether a dynamic interpreter image needs a no-relocation placement."""
    types = {struct.unpack_from("<I", table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] for index in range(e_phnum)}
    return _has_phdr_interpreter(table, e_phnum) and _PT_DYNAMIC in types


def _replacement_note_index(table: bytes, e_phnum: int) -> int | None:
    """Find a trailing PT_NOTE slot that can become an executable load.

    Dynamic linkers commonly emit separate note segments for the build id and
    ABI tag, with unrelated file ranges between them.  The last note is still
    disposable for runtime loading; requiring physical contiguity here used to
    reject otherwise valid dynamically linked ELF images.
    """
    note_indices = [
        index
        for index in range(e_phnum)
        if struct.unpack_from("<I", table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] == _PT_NOTE
    ]
    if len(note_indices) < _MIN_NOTE_ENTRIES:
        return None
    return note_indices[-1]


def _exec_anchor(binary: Any, loads: list[_Load]) -> tuple[int, int] | None:
    """``(on-disk p_vaddr, r2 vaddr)`` of the first executable ``PT_LOAD``.

    The pair is the rebase anchor: the delta between an on-disk virtual
    address and r2's view of it is constant across the whole image, so a
    fabricated on-disk address can be translated into r2 space through it.
    """
    for load in loads:
        if not load.flags & _PF_X:
            continue
        r2_vaddr = _r2_segment_vaddr(binary, load.offset)
        return None if r2_vaddr is None else (load.vaddr, r2_vaddr)
    return None


def _image_load_bias(loads: list[_Load]) -> int:
    """Return the image-relative base shared by every congruent load."""
    return min(load.vaddr - load.offset for load in loads)


def _plan_placement(binary: Any, *, allow_inline: bool = True) -> _Placement | None:
    """Compute where a new segment would be appended, without writing."""
    header = _read_physical(binary, 0, _ELF64_HEADER_SIZE)
    geometry = _phdr_table_geometry(header)
    if geometry is None:
        return None
    e_phoff, e_phnum = geometry

    table_size = e_phnum * _PHDR_ENTRY_SIZE
    table = _read_physical(binary, e_phoff, table_size)
    table_complete = len(table) >= table_size
    loads = _parse_loads(table, e_phnum) if table_complete else []
    anchor = _exec_anchor(binary, loads)
    file_size = _file_size(binary)
    if not table_complete or anchor is None or file_size <= 0:
        return None

    exec_vaddr, exec_r2_vaddr = anchor
    highest_load_vaddr = max(load.vaddr for load in loads)
    inline_load = next(
        (
            load
            for load in reversed(loads)
            if load.flags & _PF_X
            and load.vaddr == highest_load_vaddr
            and load.filesz == load.memsz
            and 0 <= file_size - (load.offset + load.filesz) <= _MAX_INLINE_TAIL_GAP
        ),
        None,
    )
    if not allow_inline and not _has_dynamic_image(table, e_phnum):
        inline_load = None
    if inline_load is not None:
        inline_r2_vaddr = _r2_segment_vaddr(binary, inline_load.offset)
        if inline_r2_vaddr is None:
            inline_r2_vaddr = exec_r2_vaddr + (inline_load.vaddr - exec_vaddr)
    if inline_load is not None and inline_r2_vaddr is not None:
        return _Placement(
            file_size=file_size,
            append_offset=file_size,
            segment_vaddr=inline_load.vaddr,
            blob_offset=file_size,
            blob_segment_vaddr=inline_load.vaddr + (file_size - inline_load.offset),
            blob_vaddr=inline_r2_vaddr + (file_size - inline_load.offset),
            e_phoff=e_phoff,
            e_phnum=e_phnum,
            table=table,
            inline_load_index=inline_load.index,
        )

    replacement_index = _replacement_note_index(table, e_phnum)
    if _has_dynamic_loader_relocation_hazard(table, e_phnum) and replacement_index is not None:
        segment_vaddr = _align_up(max(load.vaddr + load.memsz for load in loads), _SEGMENT_ALIGN)
        image_load_bias = _image_load_bias(loads)
        append_offset = _align_up(
            max(_align_up(file_size, _SEGMENT_ALIGN), segment_vaddr - image_load_bias),
            _SEGMENT_ALIGN,
        )
        blob_vaddr = exec_r2_vaddr + (segment_vaddr - exec_vaddr)
        return _Placement(
            file_size=file_size,
            append_offset=append_offset,
            segment_vaddr=segment_vaddr,
            blob_offset=append_offset,
            blob_segment_vaddr=segment_vaddr,
            blob_vaddr=blob_vaddr,
            e_phoff=e_phoff,
            e_phnum=e_phnum,
            table=table,
            replacement_load_index=replacement_index,
        )
    if _has_phdr_interpreter(table, e_phnum):
        logger.debug("Refusing fragmented injection: incomplete dynamic loader geometry")
        return None

    segment_vaddr = _align_up(max(load.vaddr + load.memsz for load in loads), _SEGMENT_ALIGN)
    image_load_bias = _image_load_bias(loads)
    append_offset = _align_up(
        max(_align_up(file_size, _SEGMENT_ALIGN), segment_vaddr - image_load_bias),
        _SEGMENT_ALIGN,
    )
    blob_offset = _align_up(append_offset + _PHDR_RESERVE_SIZE, _SEGMENT_ALIGN)
    blob_segment_vaddr = segment_vaddr + _PHDR_RESERVE_SIZE
    return _Placement(
        file_size=file_size,
        append_offset=append_offset,
        segment_vaddr=segment_vaddr,
        blob_offset=blob_offset,
        blob_segment_vaddr=blob_segment_vaddr,
        blob_vaddr=exec_r2_vaddr + (blob_segment_vaddr - exec_vaddr),
        e_phoff=e_phoff,
        e_phnum=e_phnum,
        table=table,
    )


def _retarget_phdr_entry(table: bytearray, base: int, table_offset: int, table_vaddr: int, table_size: int) -> None:
    """Point a ``PT_PHDR`` entry at the relocated program-header table."""
    struct.pack_into("<Q", table, base + _P_OFFSET, table_offset)
    struct.pack_into("<Q", table, base + _P_VADDR, table_vaddr)
    struct.pack_into("<Q", table, base + _P_PADDR, table_vaddr)
    struct.pack_into("<Q", table, base + _P_FILESZ, table_size)
    struct.pack_into("<Q", table, base + _P_MEMSZ, table_size)


def _load_entry(flags: int, offset: int, vaddr: int, size: int) -> bytes:
    """One appended ``PT_LOAD`` with page-congruent file and virtual offsets."""
    entry = bytearray(_PHDR_ENTRY_SIZE)
    struct.pack_into("<II", entry, _P_TYPE, _PT_LOAD, flags)
    struct.pack_into("<Q", entry, _P_OFFSET, offset)
    struct.pack_into("<Q", entry, _P_VADDR, vaddr)
    struct.pack_into("<Q", entry, _P_PADDR, vaddr)
    struct.pack_into("<Q", entry, _P_FILESZ, size)
    struct.pack_into("<Q", entry, _P_MEMSZ, size)
    struct.pack_into("<Q", entry, _P_ALIGN, _SEGMENT_ALIGN)
    return bytes(entry)


def _fragment_sizes(blob: bytes) -> tuple[int, ...]:
    """Split a blob at page boundaries using per-blob deterministic spans."""
    if not blob:
        return ()
    digest = hashlib.sha256(blob).digest()
    sizes: list[int] = []
    remaining = len(blob)
    for index in range(_MAX_RX_FRAGMENTS - 1):
        pages = _MIN_FRAGMENT_PAGES + digest[index] % _FRAGMENT_PAGE_VARIANTS
        size = pages * _SEGMENT_ALIGN
        if remaining <= size:
            break
        sizes.append(size)
        remaining -= size
    sizes.append(remaining)
    return tuple(sizes)


def _header_load_index(table: bytes, e_phnum: int) -> int | None:
    """Index of the ``PT_LOAD`` that maps the ELF header, if any."""
    for index in range(e_phnum):
        base = index * _PHDR_ENTRY_SIZE
        if struct.unpack_from("<I", table, base + _P_TYPE)[0] != _PT_LOAD:
            continue
        if struct.unpack_from("<Q", table, base + _P_OFFSET)[0] == 0:
            return index
    return None


def _ensure_header_load_spans_table(table: bytearray, e_phoff: int, e_phnum: int) -> bool:
    """Keep an in-place program-header table mapped by the header load."""
    header_index = _header_load_index(bytes(table), e_phnum)
    if header_index is None:
        return True
    header_base = header_index * _PHDR_ENTRY_SIZE
    header_offset = struct.unpack_from("<Q", table, header_base + _P_OFFSET)[0]
    table_end = e_phoff + e_phnum * _PHDR_ENTRY_SIZE
    header_filesz = struct.unpack_from("<Q", table, header_base + _P_FILESZ)[0]
    if table_end <= header_offset + header_filesz:
        return True
    next_offset = min(
        (
            struct.unpack_from("<Q", table, index * _PHDR_ENTRY_SIZE + _P_OFFSET)[0]
            for index in range(e_phnum)
            if (
                struct.unpack_from("<I", table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] == _PT_LOAD
                and struct.unpack_from("<Q", table, index * _PHDR_ENTRY_SIZE + _P_OFFSET)[0] > header_offset
            )
        ),
        default=None,
    )
    if next_offset is not None and table_end > next_offset:
        return False
    new_size = table_end - header_offset
    struct.pack_into("<Q", table, header_base + _P_FILESZ, new_size)
    struct.pack_into(
        "<Q",
        table,
        header_base + _P_MEMSZ,
        max(struct.unpack_from("<Q", table, header_base + _P_MEMSZ)[0], new_size),
    )
    return True


def _eh_frame_entry(offset: int, vaddr: int, size: int) -> bytes:
    """Describe an appended searchable ``.eh_frame_hdr`` range."""
    entry = bytearray(_PHDR_ENTRY_SIZE)
    struct.pack_into("<I", entry, _P_TYPE, _PT_GNU_EH_FRAME)
    struct.pack_into("<I", entry, _P_FLAGS, _PF_R)
    struct.pack_into("<Q", entry, _P_OFFSET, offset)
    struct.pack_into("<Q", entry, _P_VADDR, vaddr)
    struct.pack_into("<Q", entry, _P_PADDR, vaddr)
    struct.pack_into("<Q", entry, _P_FILESZ, size)
    struct.pack_into("<Q", entry, _P_MEMSZ, size)
    struct.pack_into("<Q", entry, _P_ALIGN, 4)
    return bytes(entry)


def _eh_frame_index(table: bytes, e_phnum: int) -> int | None:
    """Return the existing PT_GNU_EH_FRAME index, if the image has one."""
    for index in range(e_phnum):
        base = index * _PHDR_ENTRY_SIZE
        if struct.unpack_from("<I", table, base + _P_TYPE)[0] == _PT_GNU_EH_FRAME:
            return index
    return None


def _read_eh_frame_entries(binary: Any, table: bytes, index: int) -> list[tuple[int, int]] | None:
    """Decode the searchable entries from the current PT_GNU_EH_FRAME header."""
    base = index * _PHDR_ENTRY_SIZE
    offset = struct.unpack_from("<Q", table, base + _P_OFFSET)[0]
    vaddr = struct.unpack_from("<Q", table, base + _P_VADDR)[0]
    size = struct.unpack_from("<Q", table, base + _P_FILESZ)[0]
    header = _read_physical(binary, offset, size)
    if len(header) < _EH_FRAME_BASE_BYTES or header[:4] != bytes((1, 0x1B, 0x03, 0x3B)):
        return None
    count = struct.unpack_from("<I", header, 8)[0]
    table_end = _EH_FRAME_BASE_BYTES + count * 8
    if table_end > len(header):
        return None
    entries = []
    for entry_index in range(count):
        entry_offset = _EH_FRAME_BASE_BYTES + entry_index * 8
        initial = vaddr + struct.unpack_from("<i", header, entry_offset)[0]
        fde = vaddr + struct.unpack_from("<i", header, entry_offset + 4)[0]
        entries.append((initial, fde))
    return entries


def _read_eh_frame_pointer(binary: Any, table: bytes, index: int) -> int | None:
    """Return the absolute base referenced by an existing EH-frame header."""
    base = index * _PHDR_ENTRY_SIZE
    offset = struct.unpack_from("<Q", table, base + _P_OFFSET)[0]
    vaddr = struct.unpack_from("<Q", table, base + _P_VADDR)[0]
    header = _read_physical(binary, offset, _EH_FRAME_BASE_BYTES)
    if len(header) < _EH_FRAME_BASE_BYTES or header[:4] != bytes((1, 0x1B, 0x03, 0x3B)):
        return None
    pointer_field = int(vaddr) + 4
    return pointer_field + int(struct.unpack_from("<i", header, 4)[0])


def _merge_eh_frame_metadata(
    binary: Any,
    placement: _Placement,
    metadata_offset: int,
    metadata: bytes,
) -> bytes | None:
    """Add one VM FDE to the image's single searchable EH-frame index."""
    index = _eh_frame_index(placement.table, placement.e_phnum)
    if index is None:
        return metadata
    old_entries = _read_eh_frame_entries(binary, placement.table, index)
    old_eh_frame_vaddr = _read_eh_frame_pointer(binary, placement.table, index)
    if old_entries is None or old_eh_frame_vaddr is None or len(metadata) < _EH_FRAME_HEADER_BYTES:
        return None

    new_metadata_vaddr = placement.blob_segment_vaddr + metadata_offset
    if len(metadata) < _EH_FRAME_HEADER_BYTES + 4:
        return None
    cie_length = struct.unpack_from("<I", metadata, _EH_FRAME_HEADER_BYTES)[0]
    fde_offset = _EH_FRAME_HEADER_BYTES + 4 + cie_length
    if fde_offset + 12 > len(metadata):
        return None
    suffix = bytearray(metadata[_EH_FRAME_HEADER_BYTES:])
    new_header_size = _EH_FRAME_BASE_BYTES + 8 * (len(old_entries) + 1)
    new_fde_file_offset = new_header_size + (fde_offset - _EH_FRAME_HEADER_BYTES)
    initial_field = fde_offset - _EH_FRAME_HEADER_BYTES + 8
    struct.pack_into(
        "<i",
        suffix,
        initial_field,
        placement.blob_segment_vaddr - (new_metadata_vaddr + new_fde_file_offset + 8),
    )
    relocation_delta = new_header_size - _EH_FRAME_HEADER_BYTES
    image_address_delta = placement.blob_segment_vaddr - placement.blob_vaddr
    personality_cie_prefix = b"\x00\x00\x00\x00\x01zPLR\x00\x01\x78\x10"
    if suffix[4 : 4 + len(personality_cie_prefix)] == personality_cie_prefix:
        personality_field = 4 + len(personality_cie_prefix) + 2
        personality_pointer = struct.unpack_from("<i", suffix, personality_field)[0]
        struct.pack_into(
            "<i",
            suffix,
            personality_field,
            personality_pointer - relocation_delta - image_address_delta,
        )
    fde_suffix_offset = fde_offset - _EH_FRAME_HEADER_BYTES
    fde_length = struct.unpack_from("<I", suffix, fde_suffix_offset)[0]
    augmentation_length_offset = fde_suffix_offset + 16
    if (
        augmentation_length_offset < len(suffix)
        and suffix[augmentation_length_offset] == _S_DATA4_BYTES
        and augmentation_length_offset + 5 <= len(suffix)
    ):
        lsda_offset = fde_suffix_offset + 4 + fde_length + 4
        if lsda_offset + 5 <= len(suffix) and suffix[lsda_offset] == _DW_EH_PE_PCREL_SDATA4:
            landing_pad_base = struct.unpack_from("<i", suffix, lsda_offset + 1)[0]
            struct.pack_into(
                "<i",
                suffix,
                lsda_offset + 1,
                landing_pad_base - relocation_delta,
            )
    entries = [*old_entries, (placement.blob_segment_vaddr, new_metadata_vaddr + new_fde_file_offset)]
    entries.sort()

    header = bytearray(bytes((1, 0x1B, 0x03, 0x3B)))
    header.extend(struct.pack("<i", old_eh_frame_vaddr - (new_metadata_vaddr + 4)))
    header.extend(struct.pack("<I", len(entries)))
    for initial_address, fde_address in entries:
        header.extend(struct.pack("<i", initial_address - new_metadata_vaddr))
        header.extend(struct.pack("<i", fde_address - new_metadata_vaddr))
    return bytes(header) + bytes(suffix)


def _header_table_relocation(placement: _Placement, table_size: int) -> tuple[int, int] | None:
    """Find mapped slack for a relocated program table."""
    loads = _parse_loads(placement.table, placement.e_phnum)
    header = next((load for load in loads if load.offset == 0), None)
    if header is None:
        return None
    next_offset = min((load.offset for load in loads if load.offset > 0), default=None)
    current_table_end = placement.e_phoff + placement.e_phnum * _PHDR_ENTRY_SIZE
    # The original table starts at the ELF header; growing it can overwrite
    # relocations or other data in the header load, so only reuse our relocation.
    if (
        placement.e_phoff != _ELF64_HEADER_SIZE
        and header.offset <= placement.e_phoff
        and current_table_end <= header.offset + header.filesz
        and (next_offset is None or placement.e_phoff + table_size <= next_offset)
    ):
        return placement.e_phoff, header.vaddr + placement.e_phoff - header.offset
    table_offset = _align_up(header.offset + header.filesz, _PHDR_TABLE_ALIGNMENT)
    if next_offset is None or table_offset + table_size <= next_offset:
        return table_offset, header.vaddr + table_offset - header.offset

    next_vaddr = min((load.vaddr for load in loads if load.vaddr > header.vaddr), default=None)
    table_offset = _align_up(max(placement.file_size, header.offset + header.filesz), _PHDR_TABLE_ALIGNMENT)
    table_vaddr = header.vaddr + table_offset - header.offset
    if next_vaddr is not None and table_vaddr + table_size > next_vaddr:
        # The initial load has no room once the table grows past its first
        # page. Put the table in the reserved prefix of the next RX load;
        # that load is created by the caller and maps the table explicitly.
        table_offset = placement.append_offset
        table_vaddr = placement.segment_vaddr
        if table_offset + table_size <= placement.blob_offset:
            return table_offset, table_vaddr
        return None
    return table_offset, table_vaddr


def _relocated_phdr_table(
    placement: _Placement,
    fragment_sizes: tuple[int, ...],
    unwind_size: int = 0,
    metadata_offset: int = 0,
) -> tuple[bytes, int] | None:
    """Original entries and adjacent RX fragments with a loadable table.

    The final fragment goes last and has the highest virtual address: the kernel
    sizes an ET_DYN total mapping from the last ``PT_LOAD`` in table order.
    """
    existing_eh_frame = _eh_frame_index(placement.table, placement.e_phnum) is not None
    new_phnum = placement.e_phnum + len(fragment_sizes) + (1 if unwind_size and not existing_eh_frame else 0)
    table_size = new_phnum * _PHDR_ENTRY_SIZE
    relocation = _header_table_relocation(placement, table_size)
    if relocation is None:
        return None
    table_offset, table_vaddr = relocation
    table = bytearray(placement.table)
    for index in range(placement.e_phnum):
        base = index * _PHDR_ENTRY_SIZE
        if struct.unpack_from("<I", table, base + _P_TYPE)[0] == _PT_PHDR:
            _retarget_phdr_entry(table, base, table_offset, table_vaddr, table_size)
    consumed = 0
    for index, size in enumerate(fragment_sizes):
        if index == 0:
            offset = placement.append_offset
            vaddr = placement.segment_vaddr
            mapped_size = placement.blob_offset + size - placement.append_offset
        else:
            offset = placement.blob_offset + consumed
            vaddr = placement.blob_segment_vaddr + consumed
            mapped_size = size
        table.extend(
            _load_entry(
                _PF_R | _PF_X,
                offset,
                vaddr,
                mapped_size,
            )
        )
        consumed += size
    if unwind_size:
        eh_frame_entry = _eh_frame_entry(
            placement.blob_offset + metadata_offset,
            placement.blob_segment_vaddr + metadata_offset,
            unwind_size,
        )
        eh_frame_index = _eh_frame_index(bytes(table), placement.e_phnum + len(fragment_sizes))
        if eh_frame_index is None:
            table.extend(eh_frame_entry)
        else:
            base = eh_frame_index * _PHDR_ENTRY_SIZE
            table[base : base + _PHDR_ENTRY_SIZE] = eh_frame_entry
    header_index = _header_load_index(bytes(table), placement.e_phnum)
    if header_index is not None and table_offset < placement.append_offset:
        header_base = header_index * _PHDR_ENTRY_SIZE
        header_end = table_offset + len(table)
        struct.pack_into("<Q", table, header_base + _P_FILESZ, header_end)
        struct.pack_into(
            "<Q",
            table,
            header_base + _P_MEMSZ,
            max(struct.unpack_from("<Q", table, header_base + _P_MEMSZ)[0], header_end),
        )
    return bytes(table), table_offset


def _pe_preview_sections(binary: Any) -> list[tuple[str, int, int, int, int]] | None:  # noqa: PLR0911, PLR0912
    """Return validated ``(name, RVA, raw size, file offset, characteristics)`` PE sections."""
    dos = _read_physical(binary, 0, _PE_DOS_HEADER_SIZE)
    if len(dos) != _PE_DOS_HEADER_SIZE or dos[:2] != _PE_DOS_MAGIC:
        return None
    pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
    coff = _read_physical(binary, pe_offset, _PE_COFF_HEADER_SIZE)
    if len(coff) != _PE_COFF_HEADER_SIZE or coff[:4] != _PE_SIGNATURE:
        return None
    machine, section_count, _timestamp, _symbols, _symbol_count, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", coff, 4
    )
    if machine != _PE_MACHINE_AMD64 or not 1 <= section_count <= _PE_MAX_SECTIONS:
        return None
    if not characteristics & _PE_FILE_RELOCS_STRIPPED:
        return None
    optional_offset = pe_offset + 24
    optional = _read_physical(binary, optional_offset, optional_size)
    if (
        len(optional) != optional_size
        or optional_size < _PE_OPTIONAL_HEADER_MIN_SIZE
        or struct.unpack_from("<H", optional)[0] != _PE_OPTIONAL_MAGIC_PE32_PLUS
    ):
        return None
    dll_characteristics = struct.unpack_from("<H", optional, 70)[0]
    if dll_characteristics & _PE_DLL_DYNAMIC_BASE:
        return None
    directory_count = struct.unpack_from("<I", optional, 108)[0]
    if directory_count <= _PE_DIRECTORY_RELOCATIONS or optional_size < (
        _PE_OPTIONAL_HEADER_MIN_SIZE + (directory_count * 8)
    ):
        return None
    exception_rva, exception_size = struct.unpack_from(
        "<II", optional, _PE_OPTIONAL_HEADER_MIN_SIZE + _PE_DIRECTORY_EXCEPTION * 8
    )
    if exception_rva or exception_size:
        return None
    reloc_rva, reloc_size = struct.unpack_from(
        "<II", optional, _PE_OPTIONAL_HEADER_MIN_SIZE + _PE_DIRECTORY_RELOCATIONS * 8
    )
    if reloc_rva or reloc_size:
        return None
    image_size = struct.unpack_from("<I", optional, 56)[0]
    table_offset = optional_offset + optional_size
    table_size = section_count * _PE_SECTION_HEADER_SIZE
    table = _read_physical(binary, table_offset, table_size)
    if len(table) != table_size:
        return None
    file_size = _file_size(binary)
    result: list[tuple[str, int, int, int, int]] = []
    ranges: list[tuple[int, int]] = []
    for index in range(section_count):
        base = index * _PE_SECTION_HEADER_SIZE
        raw_name = table[base : base + 8].split(b"\0", 1)[0]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError:
            return None
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", table, base + 8)
        section_characteristics = struct.unpack_from("<I", table, base + 36)[0]
        if raw_size and (raw_offset + raw_size > file_size or rva + max(virtual_size, raw_size) > image_size):
            return None
        if raw_size:
            ranges.append((rva, rva + raw_size))
        result.append((name, rva, raw_size, raw_offset, section_characteristics))
    if any(item[0] in {".pdata", ".xdata"} for item in result):
        return None
    ranges.sort()
    if any(left[1] > right[0] for left, right in pairwise(ranges)):
        return None
    return result


def _macho_preview_text(binary: Any) -> tuple[int, int, bytes, int] | None:  # noqa: PLR0911, PLR0912
    """Return the fixed x86-64 image's file-backed executable __text region."""
    image = binary.path.read_bytes()
    if len(image) < _MACHO_HEADER_64_SIZE or image[:4] != _MACHO_MAGIC_64_LE:
        return None
    _magic, cpu_type, _subtype, file_type, command_count, command_bytes, flags, _reserved = struct.unpack_from(
        "<IiiIIIII", image
    )
    commands_end = _MACHO_HEADER_64_SIZE + command_bytes
    if (
        cpu_type != _MACHO_CPU_TYPE_X86_64
        or file_type != _MACHO_FILETYPE_EXECUTE
        or flags & _MACHO_FLAG_PIE
        or not 1 <= command_count <= _MACHO_MAX_COMMANDS
        or not command_count * 8 <= command_bytes <= _MACHO_MAX_COMMAND_BYTES
        or commands_end > len(image)
    ):
        return None

    cursor = _MACHO_HEADER_64_SIZE
    text_segment: tuple[int, int] | None = None
    text_section: tuple[int, int, int, int] | None = None
    for _ in range(command_count):
        if cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE > commands_end:
            return None
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE or cursor + command_size > commands_end:
            return None
        if command == _MACHO_LC_CODE_SIGNATURE:
            return None
        if command == _MACHO_LC_SEGMENT_64:
            if command_size < _MACHO_SEGMENT_64_SIZE:
                return None
            segment_name, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, section_count = struct.unpack_from(
                "<16sQQQQiiI", image, cursor + 8
            )
            if command_size < _MACHO_SEGMENT_64_SIZE + section_count * _MACHO_SECTION_64_SIZE:
                return None
            section_names = {
                struct.unpack_from("<16s", image, cursor + _MACHO_SEGMENT_64_SIZE + index * _MACHO_SECTION_64_SIZE)[
                    0
                ].split(b"\0", 1)[0]
                for index in range(section_count)
            }
            if section_names & {b"__unwind_info", b"__eh_frame", b"__compact_unwind"}:
                return None
            if segment_name.split(b"\0", 1)[0] == b"__TEXT":
                if (
                    text_segment is not None
                    or fileoff != 0
                    or vmaddr < fileoff
                    or not initprot & 0x4
                    or vmsize < filesize
                    or fileoff + filesize > len(image)
                    or vmaddr + vmsize > 1 << 64
                ):
                    return None
                text_segment = (vmaddr - fileoff, vmaddr + vmsize)
                for index in range(section_count):
                    section_offset = cursor + _MACHO_SEGMENT_64_SIZE + index * _MACHO_SECTION_64_SIZE
                    section_name, section_segment, address, size, offset, _align, relocation_offset, reloc_count = (
                        struct.unpack_from("<16s16sQQIIII", image, section_offset)
                    )
                    if section_name.split(b"\0", 1)[0] != b"__text":
                        continue
                    if (
                        section_segment.split(b"\0", 1)[0] != b"__TEXT"
                        or relocation_offset != 0
                        or reloc_count != 0
                        or address < vmaddr
                        or size == 0
                        or offset < fileoff
                        or offset + size > fileoff + filesize
                        or offset + size > len(image)
                        or address + size > vmaddr + vmsize
                        or address + size > 1 << 64
                    ):
                        return None
                    if text_section is not None:
                        return None
                    text_section = (address - (vmaddr - fileoff), offset, size, address)
        cursor += command_size
    if cursor != commands_end or text_segment is None or text_section is None:
        return None
    address, offset, size, absolute_address = text_section
    segment_base, segment_end = text_segment
    if absolute_address < segment_base or absolute_address + size > segment_end:
        return None
    section = binary.r2.cmdj("iSj") or []
    if not isinstance(section, list):
        return None
    r2_address = None
    for item in section:
        if not isinstance(item, dict) or not str(item.get("name", "")).endswith("__text"):
            continue
        try:
            section_vaddr, section_paddr, section_size = (int(item[key]) for key in ("vaddr", "paddr", "size"))
        except (KeyError, TypeError, ValueError):
            return None
        if section_paddr == offset and section_size >= size and section_vaddr in {address, absolute_address}:
            r2_address = section_vaddr
            break
    if r2_address is None:
        return None
    content = _read_physical(binary, offset, size)
    return (r2_address, offset, content, segment_base) if len(content) == size else None


def _macho_preview_cave(binary: Any) -> tuple[int, int] | None:
    """Find an unreferenced NOP cave after a return in fixed-image __text."""
    region = _macho_preview_text(binary)
    if region is None:
        return None
    address, _offset, content, runtime_base = region
    absolute_addresses = address >= runtime_base
    refs = binary.r2.cmdj("axlj")
    if not isinstance(refs, list):
        return None
    targets: set[int] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            return None
        target = ref.get("to", ref.get("addr"))
        if not isinstance(target, int):
            return None
        if absolute_addresses and target < runtime_base:
            target += runtime_base
        elif not absolute_addresses and target >= runtime_base:
            target -= runtime_base
        targets.add(target)
    caves: list[tuple[int, int]] = []
    index = 1
    while index < len(content):
        if content[index] != _MACHO_NOP_OPCODE or content[index - 1] != _MACHO_RET_OPCODE:
            index += 1
            continue
        start = index
        while index < len(content) and content[index] == _MACHO_NOP_OPCODE and index - start < _MACHO_MAX_CAVE_SIZE:
            index += 1
        cave_address = address + start
        cave_size = index - start
        if cave_size >= _MACHO_MIN_CAVE_SIZE and not any(
            cave_address <= target < cave_address + cave_size for target in targets
        ):
            caves.append((cave_address, cave_size))
    return max(caves, key=lambda cave: (cave[1], -cave[0])) if caves else None


def is_macho_x64_fixed_image_preview_target(binary: Any) -> bool:
    """Whether the image meets the bounded fixed-base Mach-O x86-64 support contract."""
    info = binary.get_arch_info()
    return (
        str(info.get("format", "")).lower().startswith("mach")
        and str(info.get("arch", "")).lower() in {"x86", "x86_64"}
        and info.get("bits") == _PE_ADDRESS_BITS
        and _macho_preview_text(binary) is not None
        and _macho_preview_cave(binary) is not None
    )


def _predict_macho_blob_vaddr(binary: Any) -> int | None:
    cave = _macho_preview_cave(binary)
    return None if cave is None else cave[0]


def macho_x64_fixed_image_runtime_bias(binary: Any) -> int | None:
    region = _macho_preview_text(binary)
    if region is None:
        return None
    return region[3] if region[0] < region[3] else 0


def _inject_macho_blob(binary: Any, blob: bytes, expected_vaddr: int | None) -> int | None:
    cave = _macho_preview_cave(binary)
    if cave is None:
        return None
    address, cave_size = cave
    if (expected_vaddr is not None and address != expected_vaddr) or len(blob) > cave_size:
        return None
    original = binary.read_bytes(address, len(blob))
    if original != b"\x90" * len(blob):
        return None
    if binary.write_bytes(address, blob) and binary.read_bytes(address, len(blob)) == blob:
        return address
    if not binary.write_bytes(address, original) or binary.read_bytes(address, len(original)) != original:
        raise OSError(f"Mach-O code cave rollback verification failed at RVA 0x{address:x}")
    return None


def _pe_preview_cave(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911, PLR0912
    """Select a large, file-backed, executable .text cave with no incoming xrefs."""
    sections = _pe_preview_sections(binary)
    if sections is None:
        return None
    try:
        from r2morph.relocations.cave_finder import CaveFinder  # noqa: PLC0415

        refs = binary.r2.cmdj("axlj")
        r2_sections = binary.get_sections()
        if not isinstance(refs, list):
            return None
        caves = CaveFinder(binary, min_size=1, protect_nop_instructions=True).find_caves()
    except Exception:
        return None
    section_by_name = {item[0]: item for item in sections}
    candidates: list[tuple[int, int]] = []
    for cave in caves:
        section = section_by_name.get(str(cave.section))
        if section is None:
            continue
        name, rva, raw_size, _raw_offset, characteristics = section
        if name != ".text" or not characteristics & _PE_SECTION_EXECUTE or not cave.is_executable:
            continue
        try:
            r2_matches = [
                item
                for item in r2_sections
                if str(item.get("name", "")) == name and int(item.get("paddr", -1)) == _raw_offset
            ]
        except (AttributeError, TypeError, ValueError):
            continue
        if len(r2_matches) != 1:
            continue
        try:
            r2_start = int(r2_matches[0]["vaddr"])
        except (KeyError, TypeError, ValueError):
            continue
        start = int(cave.address)
        end = start + int(cave.size)
        if start < r2_start or end > r2_start + raw_size or int(cave.size) > _PE_MAX_CAVE_SIZE:
            continue
        start_rva = rva + start - r2_start
        end_rva = start_rva + int(cave.size)
        incoming = False
        for ref in refs:
            if not isinstance(ref, dict):
                return None
            target = ref.get("to", ref.get("addr"))
            if not isinstance(target, int):
                return None
            target_rva = rva + target - r2_start if r2_start <= target < r2_start + raw_size else target
            if start_rva <= target_rva < end_rva:
                incoming = True
                break
        if not incoming:
            candidates.append((start, int(cave.size)))
    if not candidates:
        return None
    return min(candidates, key=lambda item: (-item[1], item[0]))


def is_pe_fixed_base_preview_target(binary: Any) -> bool:
    """Whether ``binary`` meets the bounded fixed-base PE x86-64 support contract."""
    info = binary.get_arch_info()
    if info.get("format") != "PE32+" or info.get("bits") != _PE_ADDRESS_BITS:
        return False
    return _pe_preview_sections(binary) is not None


def _predict_pe_blob_vaddr(binary: Any) -> int | None:
    cave = _pe_preview_cave(binary)
    return None if cave is None else cave[0]


def predict_blob_vaddr(binary: Any, *, allow_inline: bool = True) -> int | None:
    """
    Predict the vaddr the next appended blob will map at, without writing.

    The interpreter encodes an absolute ``jmp continuation`` whose rel32 we
    must resolve before assembly, so callers need the destination vaddr up
    front. The placement never depends on the blob, so this is exactly the
    address :func:`inject_blob` returns. Returns ``None`` whenever injection
    would be refused, for the same reasons.
    """
    try:
        arch_info = binary.get_arch_info()
    except Exception:
        arch_info = {}
    if str(arch_info.get("format", "")).lower().startswith("pe"):
        return _predict_pe_blob_vaddr(binary)
    if str(arch_info.get("format", "")).lower().startswith("mach"):
        return _predict_macho_blob_vaddr(binary)
    placement = _plan_placement(binary, allow_inline=allow_inline)
    if placement is None:
        return None
    return placement.blob_vaddr


def _inject_inline_blob(
    binary: Any,
    placement: _Placement,
    blob: bytes,
    metadata: bytes = b"",
    journal: ELFInjectionTransaction | None = None,
) -> int | None:
    """Extend the selected executable load and write the blob into its tail."""
    if placement.inline_load_index is None:
        return None
    metadata_offset = _metadata_offset(placement.blob_vaddr, len(blob)) if metadata else len(blob)
    payload_metadata = metadata
    if metadata:
        merged_metadata = _merge_eh_frame_metadata(binary, placement, metadata_offset, metadata)
        if merged_metadata is None:
            return None
        payload_metadata = merged_metadata
    payload = blob + bytes(metadata_offset - len(blob)) + payload_metadata
    table = bytearray(placement.table)
    base = placement.inline_load_index * _PHDR_ENTRY_SIZE
    old_offset = struct.unpack_from("<Q", table, base + _P_OFFSET)[0]
    new_size = placement.blob_offset - old_offset + len(payload)
    struct.pack_into("<Q", table, base + _P_FILESZ, new_size)
    struct.pack_into("<Q", table, base + _P_MEMSZ, new_size)
    eh_frame_index = _eh_frame_index(bytes(table), placement.e_phnum) if payload_metadata else None
    if payload_metadata and eh_frame_index is None:
        return None
    if eh_frame_index is not None:
        eh_base = eh_frame_index * _PHDR_ENTRY_SIZE
        struct.pack_into("<Q", table, eh_base + _P_OFFSET, placement.blob_offset + metadata_offset)
        metadata_vaddr = placement.blob_segment_vaddr + metadata_offset
        struct.pack_into("<Q", table, eh_base + _P_VADDR, metadata_vaddr)
        struct.pack_into("<Q", table, eh_base + _P_PADDR, metadata_vaddr)
        struct.pack_into("<Q", table, eh_base + _P_FILESZ, len(payload_metadata))
        struct.pack_into("<Q", table, eh_base + _P_MEMSZ, len(payload_metadata))
    if not _ensure_header_load_spans_table(table, placement.e_phoff, placement.e_phnum):
        return None
    _write_injection(binary, placement.blob_offset, payload, journal)
    _write_injection(binary, placement.e_phoff, bytes(table), journal)
    if _read_physical(binary, placement.blob_offset, len(payload)) != payload:
        logger.warning("VM blob read-back mismatch at inline offset 0x%x; injection failed", placement.blob_offset)
        return None
    logger.debug(
        "Injected %d-byte VM blob at vaddr 0x%x by extending PT_LOAD %d",
        len(blob),
        placement.blob_vaddr,
        placement.inline_load_index,
    )
    return placement.blob_vaddr


def _inject_replacement_blob(
    binary: Any,
    placement: _Placement,
    blob: bytes,
    metadata: bytes,
    journal: ELFInjectionTransaction | None = None,
) -> int | None:
    """Use a merged PT_NOTE slot for one appended executable load."""
    if placement.replacement_load_index is None:
        return None
    metadata_offset = _metadata_offset(placement.blob_vaddr, len(blob)) if metadata else len(blob)
    payload_metadata = metadata
    if metadata:
        merged_metadata = _merge_eh_frame_metadata(binary, placement, metadata_offset, metadata)
        if merged_metadata is None:
            return None
        payload_metadata = merged_metadata
    payload = blob + bytes(metadata_offset - len(blob)) + payload_metadata
    note_indices = [
        index
        for index in range(placement.e_phnum)
        if struct.unpack_from("<I", placement.table, index * _PHDR_ENTRY_SIZE + _P_TYPE)[0] == _PT_NOTE
    ]
    if len(note_indices) < _MIN_NOTE_ENTRIES:
        return None
    preserved_base = note_indices[0] * _PHDR_ENTRY_SIZE
    replacement_base = placement.replacement_load_index * _PHDR_ENTRY_SIZE
    first_offset = struct.unpack_from("<Q", placement.table, preserved_base + _P_OFFSET)[0]
    first_size = struct.unpack_from("<Q", placement.table, preserved_base + _P_FILESZ)[0]
    last_offset = struct.unpack_from("<Q", placement.table, replacement_base + _P_OFFSET)[0]
    last_size = struct.unpack_from("<Q", placement.table, replacement_base + _P_FILESZ)[0]
    table = bytearray(placement.table)
    if first_offset + first_size == last_offset:
        struct.pack_into("<Q", table, preserved_base + _P_FILESZ, last_offset + last_size - first_offset)
        struct.pack_into("<Q", table, preserved_base + _P_MEMSZ, last_offset + last_size - first_offset)
    new_load = _load_entry(
        _PF_R | _PF_X,
        placement.append_offset,
        placement.segment_vaddr,
        len(payload),
    )
    table[replacement_base : replacement_base + _PHDR_ENTRY_SIZE] = new_load
    if payload_metadata:
        eh_frame_index = _eh_frame_index(bytes(table), placement.e_phnum)
        if eh_frame_index is None:
            return None
        eh_base = eh_frame_index * _PHDR_ENTRY_SIZE
        struct.pack_into("<Q", table, eh_base + _P_OFFSET, placement.blob_offset + metadata_offset)
        metadata_vaddr = placement.blob_segment_vaddr + metadata_offset
        struct.pack_into("<Q", table, eh_base + _P_VADDR, metadata_vaddr)
        struct.pack_into("<Q", table, eh_base + _P_PADDR, metadata_vaddr)
        struct.pack_into("<Q", table, eh_base + _P_FILESZ, len(payload_metadata))
        struct.pack_into("<Q", table, eh_base + _P_MEMSZ, len(payload_metadata))
    if _ensure_header_load_spans_table(table, placement.e_phoff, placement.e_phnum):
        _write_injection(binary, placement.append_offset, payload, journal)
        _write_injection(binary, placement.e_phoff, bytes(table), journal)
        if _read_physical(binary, placement.blob_offset, len(payload)) == payload:
            return placement.blob_vaddr
        logger.warning("VM blob read-back mismatch at replacement offset 0x%x; injection failed", placement.blob_offset)
    return None


def _inject_fragmented_blob(
    binary: Any,
    placement: _Placement,
    blob: bytes,
    metadata: bytes,
    journal: ELFInjectionTransaction | None = None,
) -> int | None:
    metadata_offset = _metadata_offset(placement.blob_vaddr, len(blob)) if metadata else len(blob)
    payload_metadata = metadata
    if metadata:
        merged_metadata = _merge_eh_frame_metadata(binary, placement, metadata_offset, metadata)
        if merged_metadata is None:
            return None
        payload_metadata = merged_metadata
    payload = blob + bytes(metadata_offset - len(blob)) + payload_metadata
    fragment_sizes = _fragment_sizes(payload)
    existing_eh_frame = _eh_frame_index(placement.table, placement.e_phnum) is not None
    new_phnum = placement.e_phnum + len(fragment_sizes) + (1 if payload_metadata and not existing_eh_frame else 0)
    if not fragment_sizes or new_phnum > _MAX_PHDR_ENTRIES:
        return None
    padding = bytes(placement.append_offset - placement.file_size)
    relocated = _relocated_phdr_table(placement, fragment_sizes, len(payload_metadata), metadata_offset)
    if relocated is None:
        logger.debug("No loadable slack for the relocated program-header table; skipping injection")
        return None
    table, table_offset = relocated
    table_padding = bytes(placement.blob_offset - placement.append_offset)
    _write_injection(binary, placement.file_size, padding + table_padding + payload, journal)
    _write_injection(binary, table_offset, table, journal)
    _write_injection(binary, _E_PHOFF, struct.pack("<Q", table_offset), journal)
    _write_injection(binary, _E_PHNUM, struct.pack("<H", new_phnum), journal)
    if _read_physical(binary, placement.blob_offset, len(payload)) != payload:
        logger.warning("VM blob read-back mismatch at file offset 0x%x; injection failed", placement.blob_offset)
        return None
    logger.debug(
        "Injected %d-byte VM blob at vaddr 0x%x (file 0x%x) across %d RX fragments",
        len(blob),
        placement.blob_vaddr,
        placement.blob_offset,
        len(fragment_sizes),
    )
    return placement.blob_vaddr


def _inject_pe_blob(binary: Any, blob: bytes, expected_vaddr: int | None) -> int | None:  # noqa: PLR0911
    cave = _pe_preview_cave(binary)
    if cave is None:
        return None
    address, cave_size = cave
    if expected_vaddr is not None and address != expected_vaddr:
        return None
    if not blob or len(blob) > cave_size:
        return None
    before = binary.read_bytes(address, len(blob))
    if before is None or len(before) != len(blob):
        return None

    def restore_before() -> bool:
        try:
            return bool(binary.write_bytes(address, before)) and binary.read_bytes(address, len(before)) == before
        except Exception:
            logger.exception("Failed to restore PE code cave after VM blob write failure")
            return False

    try:
        if not binary.write_bytes(address, blob):
            if not restore_before():
                raise OSError(f"PE code cave rollback verification failed at RVA 0x{address:x}")
            return None
        if binary.read_bytes(address, len(blob)) != blob:
            if not restore_before():
                raise OSError(f"PE code cave rollback verification failed at RVA 0x{address:x}")
            return None
    except Exception as exc:
        if not restore_before():
            logger.exception("PE code cave write failed at RVA 0x%x", address)
            raise OSError(f"PE code cave rollback verification failed at RVA 0x{address:x}") from exc
        return None
    logger.debug("Injected %d-byte VM blob into fixed-base PE .text cave at RVA 0x%x", len(blob), address)
    return address


def inject_blob(  # noqa: PLR0911, PLR0912
    binary: Any,
    blob: bytes,
    unwind_metadata: bytes | None = None,
    *,
    expected_vaddr: int | None = None,
    transaction: ELFInjectionTransaction | None = None,
) -> int | None:
    """
    Place ``blob`` in an existing executable load or adjacent new fragments.

    Returns the virtual address (in r2's address space) the blob is mapped
    at, or ``None`` when the binary's geometry does not admit a new segment
    (the binary is left untouched).
    """
    if not blob:
        return None
    try:
        arch_info = binary.get_arch_info()
    except Exception:
        arch_info = {}
    if str(arch_info.get("format", "")).lower().startswith("pe"):
        if unwind_metadata:
            return None
        return _inject_pe_blob(binary, blob, expected_vaddr)
    if str(arch_info.get("format", "")).lower().startswith("mach"):
        if unwind_metadata:
            return None
        return _inject_macho_blob(binary, blob, expected_vaddr)
    owns_transaction = transaction is None
    try:
        journal = transaction or ELFInjectionTransaction(binary)
    except (OSError, TypeError, ValueError) as error:
        logger.warning("Skipping ELF VM injection without a rollback-capable backing file: %s", error)
        return None

    try:
        placement = _plan_placement(binary, allow_inline=unwind_metadata is None)
        if placement is None:
            logger.debug("ELF64 geometry admits no fragmented payload; skipping virtualization")
            journal.commit()
            return None
        if placement.replacement_load_index is not None:
            result = _inject_replacement_blob(binary, placement, blob, unwind_metadata or b"", journal)
        elif placement.inline_load_index is not None:
            result = _inject_inline_blob(binary, placement, blob, unwind_metadata or b"", journal)
        else:
            result = _inject_fragmented_blob(binary, placement, blob, unwind_metadata or b"", journal)

        if result is None:
            journal.rollback()
            return None
        if not journal.verify():
            journal.rollback()
            logger.warning("ELF VM injection readback failed; original image restored")
            return None
        if owns_transaction:
            journal.commit()
        return result
    except BaseException as error:
        try:
            journal.rollback()
        except MutationRollbackError as rollback_error:
            raise rollback_error from error
        raise
