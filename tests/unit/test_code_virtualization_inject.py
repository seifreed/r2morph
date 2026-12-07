"""
Contract: VM blobs use an existing executable tail when possible and otherwise
occupy adjacent fragmented loads above the image.

The injector extends the final executable ``PT_LOAD`` when it reaches the end
of the file. Otherwise it relocates the program-header table into the first
page-aligned read/execute fragment and maps each VM blob through adjacent
fragments. This keeps the VM's address range contiguous without a standalone
metadata load. ET_EXEC and ET_DYN take the same path.

These tests drive the real injector against real ELF files and verify the
result by re-parsing the produced bytes with ``struct`` - an oracle independent
of the code that wrote them. Beyond the individual field assertions, every
produced image is held up against the full set of loader invariants in
``tests.utils.elf_load_invariants``, because an emulator will run a
structurally invalid image without complaint and only a strict loader would
otherwise notice.
"""

from __future__ import annotations

import itertools
import shutil
import struct
from dataclasses import astuple, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization_inject import (
    _MAX_PHDR_ENTRIES,
    _PHDR_ENTRY_SIZE,
    _SEGMENT_ALIGN,
    _file_size,
    _fragment_sizes,
    _pe_preview_cave,
    _read_physical,
    _replacement_note_index,
    _write_physical,
    inject_blob,
    predict_blob_vaddr,
)
from r2morph.platform.elf_unwind import (
    _PT_GNU_EH_FRAME,
    VmEhFrameSpec,
    build_vm_eh_frame,
    build_vm_eh_frame_with_lsda,
)
from r2morph.relocations.cave_finder import CaveFinder, CodeCave
from tests.utils.assertions import expect
from tests.utils.elf_load_invariants import (
    ELF64_HEADER_SIZE,
    HEADER_SEGMENT_SPAN,
    LOAD_VADDR_OVERLAP,
    PHDR_FORMAT,
    PT_LOAD,
    PT_PHDR,
    ProgramHeader,
    assert_loadable,
    load_invariant_violations,
    program_headers,
)

_DATASET = Path(__file__).resolve().parents[2] / "fixtures" / "dataset"
# Non-PIE absolute image: p_vaddr values are the final runtime addresses.
_FIXTURE_EXEC = _DATASET / "elf_switch_abs_x86_64"
# Position-independent image: a RW/DYNAMIC load sits above the code, which the
# previous segment-extension scheme could never append past.
_FIXTURE_DYN = _DATASET / "elf_switch_pie_x86_64"
_FIXTURE_LARGE_WRITE = _DATASET / "elf_vm_arith_x86_64"
_FIXTURE_COMPACT = _DATASET / "elf_vm_movd_x86_64"
_FIXTURE_UNWIND = _DATASET / "elf_vm_unwind_x86_64"
_REPEATED_INJECTION_COUNT = 5

# ELF64 header field offsets used by the verification oracle.
_E_PHOFF = 0x20
_E_PHNUM = 0x38
_PT_NULL = 0
_PT_INTERP = 3
_PF_X = 0x1
_PF_R = 0x4
_PF_W = 0x2
# Alignment a linker gives PT_PHDR: the table only needs natural 8-byte alignment.
_PHDR_TABLE_ALIGN = 8

_ET_EXEC = 2
_EM_X86_64 = 0x3E
_EV_CURRENT = 1
# Absolute base of the hand-built image; well clear of the fixtures' addresses.
_SYNTHETIC_IMAGE_BASE = 0x400000
_SYNTHETIC_PHNUM = 2
# xor edi, edi; mov eax, 60; syscall - never executed, it only gives the
# synthetic executable segment a plausible non-empty body.
_SYNTHETIC_CODE = b"\x31\xff\xb8\x3c\x00\x00\x00\x0f\x05"
_TEST_PERSONALITY_ADDRESS = 0x401090

_BLOB_SIZE = 256
_BLOB = bytes((index * 13 + 5) & 0xFF for index in range(_BLOB_SIZE))
# Comfortably past one r2 command buffer (~2 KiB of blob = ~4 KiB of hex).
_OVERSIZED_BLOB_SIZE = 8192
_FRAGMENTED_BLOB_SIZE = 0x9000


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _overwrite_program_header(path: Path, index: int, header: ProgramHeader) -> None:
    """Put ``header`` back at entry ``index``, to hand the oracle a broken image."""
    raw = bytearray(path.read_bytes())
    e_phoff = struct.unpack_from("<Q", raw, _E_PHOFF)[0]
    struct.pack_into(PHDR_FORMAT, raw, e_phoff + index * _PHDR_ENTRY_SIZE, *astuple(header))
    path.write_bytes(bytes(raw))


def _header_segment_index(path: Path) -> int:
    """Index of the PT_LOAD that maps the ELF header itself."""
    headers = program_headers(path)
    return next(i for i, entry in enumerate(headers) if entry.p_type == PT_LOAD and entry.p_offset == 0)


def _copy_fixture(fixture: Path, tmp_path: Path) -> Path:
    if not fixture.exists():
        pytest.skip(f"fixture missing: {fixture}")
    target = tmp_path / fixture.name
    shutil.copy(fixture, target)
    return target


def _inject_into(path: Path, blob: bytes) -> int | None:
    binary = Binary(str(path), writable=True)
    binary.open()
    try:
        return inject_blob(binary, blob)
    finally:
        binary.close()


def _predict_for(path: Path) -> int | None:
    binary = Binary(str(path), writable=True)
    binary.open()
    try:
        return predict_blob_vaddr(binary)
    finally:
        binary.close()


@pytest.mark.parametrize("preferred_va", (False, True))
def test_pe_preview_cave_normalizes_r2_addresses(preferred_va: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    image = bytearray(0x400)
    pe_offset = 0x80
    optional_size = 0xF0
    text_rva = 0x1000
    text_file_offset = 0x200
    text_size = 0x200
    image_base = 0x140000000
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe_offset + 4, 0x8664, 1, 0, 0, 0, optional_size, 1)
    optional = pe_offset + 24
    struct.pack_into("<H", image, optional, 0x20B)
    struct.pack_into("<Q", image, optional + 24, image_base)
    struct.pack_into("<I", image, optional + 56, 0x3000)
    struct.pack_into("<I", image, optional + 108, 16)
    section_header = optional + optional_size
    image[section_header : section_header + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, section_header + 8, text_size, text_rva, text_size, text_file_offset)
    struct.pack_into("<I", image, section_header + 36, 0x60000020)

    section_vaddr = text_rva + (image_base if preferred_va else 0)
    cave_address = section_vaddr + 0x100

    class _R2:
        def __init__(self) -> None:
            self.refs: list[dict[str, int]] = []

        def cmd(self, command: str) -> str:
            if not command.startswith("p8 "):
                return ""
            size, offset = (int(value) for value in command[3:].replace("@", "").split())
            return image[offset : offset + size].hex()

        def cmdj(self, command: str) -> object:
            if command == "ij":
                return {"core": {"size": len(image)}}
            if command == "axlj":
                return self.refs
            raise AssertionError(command)

    binary = SimpleNamespace(
        r2=_R2(),
        get_sections=lambda: [
            {
                "name": ".text",
                "vaddr": section_vaddr,
                "paddr": text_file_offset,
                "size": text_size,
                "vsize": text_size,
                "perm": "r-x",
            }
        ],
    )
    monkeypatch.setattr(
        CaveFinder,
        "find_caves",
        lambda _self: [CodeCave(cave_address, 0x40, ".text", True)],
    )

    expect(_pe_preview_cave(binary) == (cave_address, 0x40))
    binary.r2.refs = [{"to": cave_address + 8}]
    expect(_pe_preview_cave(binary) is None)


def _phdr_entry(*values: int) -> bytes:
    p_type, p_flags, p_offset, p_vaddr, p_size, p_align = values
    return struct.pack(PHDR_FORMAT, p_type, p_flags, p_offset, p_vaddr, p_vaddr, p_size, p_size, p_align)


def _synthetic_phdr_table(e_phnum: int, include_interp: bool = False) -> bytes:
    """PT_PHDR plus one executable PT_LOAD, padded out with PT_NULL entries."""
    table_size = e_phnum * _PHDR_ENTRY_SIZE
    code_offset = _align_up(ELF64_HEADER_SIZE + table_size, _SEGMENT_ALIGN)
    image_size = code_offset + len(_SYNTHETIC_CODE)
    table_vaddr = _SYNTHETIC_IMAGE_BASE + ELF64_HEADER_SIZE
    entries = [
        _phdr_entry(PT_PHDR, _PF_R, ELF64_HEADER_SIZE, table_vaddr, table_size, _PHDR_TABLE_ALIGN),
        _phdr_entry(PT_LOAD, _PF_R | _PF_X, 0, _SYNTHETIC_IMAGE_BASE, image_size, _SEGMENT_ALIGN),
    ]
    if include_interp:
        entries.append(
            _phdr_entry(
                PT_LOAD,
                _PF_R | _PF_W,
                code_offset + len(_SYNTHETIC_CODE) - 1,
                _SYNTHETIC_IMAGE_BASE + 0x2000,
                1,
                _SEGMENT_ALIGN,
            )
        )
        entries.append(_phdr_entry(_PT_INTERP, _PF_R, code_offset, _SYNTHETIC_IMAGE_BASE + code_offset, 1, 1))
    entries += [_phdr_entry(_PT_NULL, 0, 0, 0, 0, 0)] * (e_phnum - len(entries))
    return b"".join(entries)


def _elf64_header(entry: int, e_phnum: int, e_phentsize: int) -> bytes:
    header = bytearray(ELF64_HEADER_SIZE)
    header[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 0x10, _ET_EXEC, _EM_X86_64, _EV_CURRENT)
    struct.pack_into("<QQQ", header, 0x18, entry, ELF64_HEADER_SIZE, 0)
    struct.pack_into("<IHHHHHH", header, 0x30, 0, ELF64_HEADER_SIZE, e_phentsize, e_phnum, 0, 0, 0)
    return bytes(header)


def _write_synthetic_elf(
    path: Path,
    e_phnum: int = _SYNTHETIC_PHNUM,
    e_phentsize: int = _PHDR_ENTRY_SIZE,
    include_interp: bool = False,
) -> Path:
    """Hand-build a minimal ELF64 carrying a PT_PHDR and an executable PT_LOAD."""
    table = _synthetic_phdr_table(e_phnum, include_interp)
    code_offset = _align_up(ELF64_HEADER_SIZE + len(table), _SEGMENT_ALIGN)
    image = bytearray(code_offset + len(_SYNTHETIC_CODE))
    image[0:ELF64_HEADER_SIZE] = _elf64_header(_SYNTHETIC_IMAGE_BASE + code_offset, e_phnum, e_phentsize)
    image[ELF64_HEADER_SIZE : ELF64_HEADER_SIZE + len(table)] = table
    image[code_offset:] = _SYNTHETIC_CODE
    path.write_bytes(bytes(image))
    return path


def _blob_at(path: Path, vaddr: int, size: int) -> bytes:
    """Resolve ``vaddr`` to the contiguous file bytes behind RX fragments."""
    owner = next(
        entry
        for entry in program_headers(path)
        if entry.p_type == PT_LOAD and entry.p_vaddr <= vaddr < entry.p_vaddr + entry.p_memsz
    )
    offset = owner.p_offset + (vaddr - owner.p_vaddr)
    return path.read_bytes()[offset : offset + size]


def test_write_physical_round_trips_blob_larger_than_r2_command_buffer(tmp_path: Path) -> None:
    """A single ``wx`` is truncated past r2's ~4 KiB line buffer, so the writer chunks."""
    target = _copy_fixture(_FIXTURE_LARGE_WRITE, tmp_path)
    blob = bytes((index * 31 + 7) & 0xFF for index in range(_OVERSIZED_BLOB_SIZE))

    binary = Binary(str(target), writable=True)
    binary.open()
    try:
        offset = _file_size(binary)
        _write_physical(binary, offset, blob)
        readback = _read_physical(binary, offset, len(blob))
    finally:
        binary.close()

    expect(readback == blob)


def test_inject_blob_non_pie_binary_maps_blob_at_returned_vaddr(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_EXEC, tmp_path)

    injected = _inject_into(target, _BLOB)

    expect(injected is not None and _blob_at(target, injected, _BLOB_SIZE) == _BLOB)


def test_inject_blob_position_independent_binary_maps_blob_at_returned_vaddr(tmp_path: Path) -> None:
    """The ET_DYN case the previous segment-extension scheme always refused."""
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    injected = _inject_into(target, _BLOB)

    expect(injected is not None and _blob_at(target, injected, _BLOB_SIZE) == _BLOB)


def test_inject_blob_appended_segment_offset_is_congruent_with_its_vaddr(tmp_path: Path) -> None:
    """``p_offset == p_vaddr (mod p_align)``; a violating segment maps wrong."""
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    _inject_into(target, _BLOB)

    appended = program_headers(target)[-1]
    expect(appended.p_offset % _SEGMENT_ALIGN == appended.p_vaddr % _SEGMENT_ALIGN)


def test_inject_blob_appended_segment_starts_above_every_existing_load(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    existing = [entry for entry in program_headers(target) if entry.p_type == PT_LOAD]

    _inject_into(target, _BLOB)

    appended = program_headers(target)[-1]
    expect(all(appended.p_vaddr >= entry.p_vaddr + entry.p_memsz for entry in existing))


def test_inject_blob_appends_a_read_execute_load_segment(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    _inject_into(target, _BLOB)

    appended = program_headers(target)[-1]
    expect((appended.p_type, appended.p_flags) == (PT_LOAD, _PF_R | _PF_X))


def test_inject_blob_extends_final_executable_load_when_tail_is_available(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_LARGE_WRITE, tmp_path)
    before = len(program_headers(target))

    injected = _inject_into(target, _BLOB)

    headers = program_headers(target)
    raw = target.read_bytes()
    executable = headers[-1]
    expect(
        injected is not None
        and len(headers) == before
        and raw[-_BLOB_SIZE:] == _BLOB
        and executable.p_type == PT_LOAD
        and executable.p_flags == _PF_R | _PF_X
        and executable.p_filesz == len(raw) - executable.p_offset
    )


def test_predict_blob_vaddr_matches_the_vaddr_injection_returns(tmp_path: Path) -> None:
    """Callers hard-assert the two agree and roll the mutation back otherwise."""
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    predicted = _predict_for(target)

    expect(predicted == _inject_into(target, _BLOB))


def test_inject_blob_adds_rx_fragments_and_relocated_table(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    before = struct.unpack_from("<H", target.read_bytes(), _E_PHNUM)[0]

    _inject_into(target, _BLOB)

    expect(struct.unpack_from("<H", target.read_bytes(), _E_PHNUM)[0] == before + len(_fragment_sizes(_BLOB)))


def test_inject_blob_publishes_vm_unwind_range(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    binary = Binary(str(target), writable=True)
    binary.open()
    try:
        blob_vaddr = predict_blob_vaddr(binary, allow_inline=False)
        if blob_vaddr is None:
            raise AssertionError("unwind-enabled injection did not produce a placement")
        metadata = build_vm_eh_frame(blob_vaddr, len(_BLOB), 0x400, blob_vaddr + len(_BLOB))
        injected = inject_blob(binary, _BLOB, unwind_metadata=metadata)
    finally:
        binary.close()

    headers = program_headers(target)
    eh_frame = next(header for header in headers if header.p_type == _PT_GNU_EH_FRAME)
    expect(
        injected == blob_vaddr
        and eh_frame.p_filesz == len(metadata)
        and target.read_bytes()[eh_frame.p_offset : eh_frame.p_offset + eh_frame.p_filesz] == metadata
    )


def test_second_blob_extends_the_existing_tail_without_new_headers(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    _inject_into(target, _BLOB)
    after_first = struct.unpack_from("<H", target.read_bytes(), _E_PHNUM)[0]

    _inject_into(target, _BLOB[::-1])

    expect(struct.unpack_from("<H", target.read_bytes(), _E_PHNUM)[0] == after_first)


def test_second_fragmented_blob_maps_each_blob_at_its_returned_address(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    first = _inject_into(target, _BLOB)
    second = _inject_into(target, _BLOB[::-1])

    expect(
        first is not None
        and second is not None
        and (
            _blob_at(target, first, _BLOB_SIZE),
            _blob_at(target, second, _BLOB_SIZE),
        )
        == (_BLOB, _BLOB[::-1])
    )


def test_predict_second_blob_address_matches_fragmented_injection(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    _inject_into(target, _BLOB)

    predicted = _predict_for(target)

    expect(predicted == _inject_into(target, _BLOB[::-1]))


def test_second_fragmented_blob_preserves_strict_loader_invariants(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    _inject_into(target, _BLOB)

    _inject_into(target, _BLOB[::-1])

    assert_loadable(target)


def test_repeated_unwind_blob_injection_reuses_mapped_table_slack(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_EXEC, tmp_path)
    injected_addresses: list[int] = []

    for index in range(_REPEATED_INJECTION_COUNT):
        blob = bytes((offset * (index + 7) + index) & 0xFF for offset in range(_BLOB_SIZE))
        binary = Binary(str(target), writable=True)
        binary.open()
        try:
            blob_vaddr = predict_blob_vaddr(binary, allow_inline=False)
            if blob_vaddr is None:
                raise AssertionError("unwind-enabled injection did not produce a placement")
            metadata = build_vm_eh_frame(blob_vaddr, len(blob), 0x400, blob_vaddr + len(blob))
            injected = inject_blob(binary, blob, unwind_metadata=metadata)
        finally:
            binary.close()
        if injected is None:
            raise AssertionError(f"unwind-enabled injection failed on iteration {index}")
        injected_addresses.append(injected)
        expect(_blob_at(target, injected, len(blob)) == blob)

    expect(len(set(injected_addresses)) == _REPEATED_INJECTION_COUNT)
    raw = target.read_bytes()
    e_phoff = struct.unpack_from("<Q", raw, _E_PHOFF)[0]
    header_segment = next(entry for entry in program_headers(target) if entry.p_type == PT_LOAD and entry.p_offset == 0)
    expect(header_segment.p_offset <= e_phoff < header_segment.p_offset + header_segment.p_filesz)
    assert_loadable(target)


def test_inject_blob_relocates_phoff_inside_the_first_rx_load(tmp_path: Path) -> None:
    """The kernel derives AT_PHDR from the PT_LOAD that contains e_phoff."""
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    _inject_into(target, _BLOB)

    e_phoff = struct.unpack_from("<Q", target.read_bytes(), _E_PHOFF)[0]
    owner = next(
        entry
        for entry in program_headers(target)
        if entry.p_type == PT_LOAD and entry.p_offset <= e_phoff < entry.p_offset + entry.p_filesz
    )
    expect(owner.p_flags & _PF_R)


def test_inject_blob_keeps_relocated_table_on_image_load_bias(tmp_path: Path) -> None:
    """The relocated table must match the base plus e_phoff kernel formula."""
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)

    _inject_into(target, _BLOB)

    headers = program_headers(target)
    e_phoff = struct.unpack_from("<Q", target.read_bytes(), _E_PHOFF)[0]
    loads = [entry for entry in headers if entry.p_type == PT_LOAD]
    table_load = next(entry for entry in loads if entry.p_offset <= e_phoff < entry.p_offset + entry.p_filesz)
    image_load_bias = min(entry.p_vaddr - entry.p_offset for entry in loads)
    expect(table_load.p_vaddr - table_load.p_offset == image_load_bias)


def test_inject_blob_retargets_pt_phdr_at_the_relocated_table(tmp_path: Path) -> None:
    """Without this a dynamic loader computes the wrong load bias for a PIE."""
    target = _write_synthetic_elf(tmp_path / "synthetic")
    target.write_bytes(target.read_bytes() + b"trailing data" * (1 << 20))

    _inject_into(target, _BLOB)

    headers = program_headers(target)
    pt_phdr = next(entry for entry in headers if entry.p_type == PT_PHDR)
    e_phoff = struct.unpack_from("<Q", target.read_bytes(), _E_PHOFF)[0]
    expect((pt_phdr.p_offset, pt_phdr.p_filesz) == (e_phoff, len(headers) * _PHDR_ENTRY_SIZE))


def test_large_blob_is_split_into_adjacent_rx_fragments(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    blob = bytes((index * 17 + 3) & 0xFF for index in range(_FRAGMENTED_BLOB_SIZE))
    before = len(program_headers(target))

    injected = _inject_into(target, blob)

    fragments = program_headers(target)[before:]
    expect(
        injected is not None
        and len(fragments) > 1
        and all((entry.p_type, entry.p_flags) == (PT_LOAD, _PF_R | _PF_X) for entry in fragments)
        and all(
            left.p_vaddr + left.p_memsz == right.p_vaddr and left.p_offset + left.p_filesz == right.p_offset
            for left, right in itertools.pairwise(fragments)
        )
        and _blob_at(target, injected, len(blob)) == blob
    )


@pytest.mark.parametrize("fixture", [_FIXTURE_EXEC, _FIXTURE_DYN])
def test_inject_blob_keeps_the_header_segment_spanning_the_program_header_table(fixture: Path, tmp_path: Path) -> None:
    # Appending an entry lengthens the ELF-header-plus-table prefix. A loader that
    # locates the table from the image base instead of AT_PHDR refuses an image whose
    # first loadable segment is shorter than that prefix - observed as a hard refusal
    # ("first load segment does not span the elf header size") on an image whose
    # header segment covered 457 of the 512 bytes the grown table needed.
    target = _copy_fixture(fixture, tmp_path)

    _inject_into(target, _BLOB)

    headers = program_headers(target)
    header_segment = next(e for e in headers if e.p_type == PT_LOAD and e.p_offset == 0)
    expect(not (header_segment.p_filesz < ELF64_HEADER_SIZE + len(headers) * _PHDR_ENTRY_SIZE))


@pytest.mark.parametrize("fixture", [_FIXTURE_EXEC, _FIXTURE_DYN])
def test_inject_blob_keeps_the_header_segment_clear_of_the_next_segment(fixture: Path, tmp_path: Path) -> None:
    # Growing that segment must never let it run into the one above it.
    target = _copy_fixture(fixture, tmp_path)

    _inject_into(target, _BLOB)

    loads = [entry for entry in program_headers(target) if entry.p_type == PT_LOAD]
    header_segment = next(entry for entry in loads if entry.p_offset == 0)
    above = [entry.p_vaddr for entry in loads if entry.p_vaddr > header_segment.p_vaddr]
    expect(not (header_segment.p_vaddr + header_segment.p_memsz > min(above)))


def test_inject_blob_with_existing_unwind_metadata_keeps_the_table_loadable(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_UNWIND, tmp_path)

    _inject_into(target, _BLOB)

    expect(not load_invariant_violations(target))


def test_inject_blob_relocates_lsda_personality_pointer(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_UNWIND, tmp_path)
    binary = Binary(str(target), writable=True)
    binary.open()
    try:
        blob_vaddr = predict_blob_vaddr(binary, allow_inline=False)
        if blob_vaddr is None:
            raise AssertionError("unwind-enabled injection did not produce a placement")
        metadata_vaddr = _align_up(blob_vaddr + len(_BLOB), 4)
        metadata = build_vm_eh_frame_with_lsda(
            VmEhFrameSpec(
                blob_vaddr,
                len(_BLOB),
                0x400,
                metadata_vaddr,
                lsda_template=(0xFF, 0xFF, None, 0, bytes((0x00,))),
                personality=_TEST_PERSONALITY_ADDRESS,
            )
        )
        injected = inject_blob(binary, _BLOB, unwind_metadata=metadata)
    finally:
        binary.close()

    headers = program_headers(target)
    eh_frame = next(header for header in headers if header.p_type == _PT_GNU_EH_FRAME)
    raw = target.read_bytes()[eh_frame.p_offset : eh_frame.p_offset + eh_frame.p_filesz]
    count = struct.unpack_from("<I", raw, 8)[0]
    entry_offset = next(
        12 + index * 8
        for index in range(count)
        if eh_frame.p_vaddr + struct.unpack_from("<i", raw, 12 + index * 8)[0] == blob_vaddr
    )
    fde_vaddr = eh_frame.p_vaddr + struct.unpack_from("<i", raw, entry_offset + 4)[0]
    fde_offset = fde_vaddr - eh_frame.p_vaddr
    cie_pointer = struct.unpack_from("<I", raw, fde_offset + 4)[0]
    cie_vaddr = fde_vaddr + 4 - cie_pointer
    personality_field = cie_vaddr - eh_frame.p_vaddr + 19
    personality = personality_field + struct.unpack_from("<i", raw, personality_field)[0] + eh_frame.p_vaddr

    expect(injected == blob_vaddr and personality == _TEST_PERSONALITY_ADDRESS)


def test_inject_blob_handles_compact_load_layout_without_rejecting_the_image(tmp_path: Path) -> None:
    target = _copy_fixture(_FIXTURE_COMPACT, tmp_path)

    injected = _inject_into(target, _BLOB)

    expect(injected is not None and not load_invariant_violations(target))


def test_inject_blob_refuses_unexpected_program_header_entry_size(tmp_path: Path) -> None:
    target = _write_synthetic_elf(tmp_path / "wide_entries", e_phentsize=_PHDR_ENTRY_SIZE + 8)

    expect(not (_inject_into(target, _BLOB) is not None))


def test_replacement_note_index_accepts_noncontiguous_dynamic_notes() -> None:
    entries = (
        _phdr_entry(PT_LOAD, _PF_R, 0, 0x400000, 0x1000, _SEGMENT_ALIGN),
        _phdr_entry(4, _PF_R, 0x100, 0x400100, 32, 4),
        _phdr_entry(4, _PF_R, 0x500, 0x400500, 32, 4),
    )
    table = b"".join(entries)

    expect(_replacement_note_index(table, len(entries)) == len(entries) - 1)


def test_inject_blob_refuses_loader_unsafe_dynamic_header_relocation(tmp_path: Path) -> None:
    target = _write_synthetic_elf(tmp_path / "dynamic", e_phnum=4, include_interp=True)
    target.write_bytes(target.read_bytes() + b"trailing data")
    before = target.read_bytes()

    expect(_inject_into(target, _BLOB) is None and target.read_bytes() == before)


def test_inject_blob_refuses_program_header_count_at_the_growth_cap(tmp_path: Path) -> None:
    target = _write_synthetic_elf(tmp_path / "capped", e_phnum=_MAX_PHDR_ENTRIES)

    expect(not (_inject_into(target, _BLOB) is not None))


def test_inject_blob_refusal_leaves_the_binary_untouched(tmp_path: Path) -> None:
    target = _write_synthetic_elf(tmp_path / "capped", e_phnum=_MAX_PHDR_ENTRIES)
    before = target.read_bytes()

    _inject_into(target, _BLOB)

    expect(target.read_bytes() == before)


@pytest.mark.parametrize("fixture", [_FIXTURE_EXEC, _FIXTURE_DYN])
def test_inject_blob_output_satisfies_every_strict_loader_invariant(fixture: Path, tmp_path: Path) -> None:
    # The assertions above each pin one field the injector writes. This one pins the
    # whole shape of the produced image against the rules a strict loader checks
    # before it maps anything - the class of defect that emulation and the kernel
    # both wave through, and that a container run is otherwise the only way to see.
    target = _copy_fixture(fixture, tmp_path)

    _inject_into(target, _BLOB)

    assert_loadable(target)


def test_loader_invariants_reject_a_header_segment_shorter_than_the_program_header_table(tmp_path: Path) -> None:
    # Proof that the oracle bites, on the exact defect that shipped: the injector adds
    # a program header, so the prefix a loader must find mapped grows, and an image
    # whose header segment stayed short of it is refused. Shrinking p_filesz by one
    # byte below the prefix is the smallest form of that image.
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    _inject_into(target, _BLOB)
    index = _header_segment_index(target)
    prefix_size = ELF64_HEADER_SIZE + len(program_headers(target)) * _PHDR_ENTRY_SIZE
    _overwrite_program_header(target, index, replace(program_headers(target)[index], p_filesz=prefix_size - 1))

    violations = load_invariant_violations(target)

    expect(any(violation.startswith(HEADER_SEGMENT_SPAN) for violation in violations))


def test_loader_invariants_reject_a_load_segment_covering_another_segments_addresses(tmp_path: Path) -> None:
    # The other shipped defect: a segment whose address range claims memory another
    # PT_LOAD already owns, which aliases unrelated file bytes into the image. Here
    # the header segment is stretched over the appended one to reproduce that shape
    # without disturbing any other field the oracle looks at.
    target = _copy_fixture(_FIXTURE_DYN, tmp_path)
    _inject_into(target, _BLOB)
    index = _header_segment_index(target)
    header_segment, appended = program_headers(target)[index], program_headers(target)[-1]
    swallowing = appended.p_vaddr + appended.p_memsz - header_segment.p_vaddr
    _overwrite_program_header(target, index, replace(header_segment, p_memsz=swallowing))

    violations = load_invariant_violations(target)

    expect(any(violation.startswith(LOAD_VADDR_OVERLAP) for violation in violations))
