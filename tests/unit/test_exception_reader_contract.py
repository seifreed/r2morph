import struct

from r2morph.analysis.exception_models import ExceptionAction
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.mutations.code_virtualization_apply import _read_exception_frames
from r2morph.mutations.full_cff_patching import _unwind_overlaps_ranges
from tests._doubles.in_memory_pe_pdata_binary import InMemoryPEPdataBinary
from tests.utils.assertions import expect

_EH_FRAME_ADDRESS = 0x7000
_LSDA_ADDRESS = 0x8000
_MACHO_TEXT_ADDRESS = 0x400000
_MACHO_UNWIND_ADDRESS = 0x9000
_MACHO_REGULAR_PAGE_KIND = 2
_MACHO_COMPRESSED_PAGE_KIND = 3
_FUNCTION_ADDRESS = 0x401000
_REBASED_LSDA_ADDRESS = 0x4000
_LSDA_ACTION_TABLE_OFFSET = 8


class _InMemoryElfExceptionBinary:
    def __init__(self) -> None:
        self._eh_frame = self._build_eh_frame()
        self._lsda = bytes((0xFF, 0xFF, 0x01, 0x04, 0x00, 0x04, 0x08, 0x01, 0x01, 0x00))

    def get_arch_info(self) -> dict[str, int | str]:
        return {"format": "ELF64", "bits": 64}

    def get_sections(self) -> list[dict[str, int | str]]:
        return [
            {"name": ".eh_frame", "addr": _EH_FRAME_ADDRESS, "size": len(self._eh_frame)},
            {"name": ".gcc_except_table", "addr": _LSDA_ADDRESS, "size": len(self._lsda)},
        ]

    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _EH_FRAME_ADDRESS:
            return self._eh_frame[:size]
        if address == _LSDA_ADDRESS:
            return self._lsda[:size]
        return b""

    @staticmethod
    def _entry(body: bytes) -> bytes:
        return struct.pack("<I", len(body)) + body

    @classmethod
    def _build_eh_frame(cls) -> bytes:
        cie_body = struct.pack("<I", 0) + b"\x01zPLR\x00" + b"\x01\x78\x10" + bytes((3, 0xFF, 0x1B, 0x1B))
        cie = cls._entry(cie_body)
        fde_start = len(cie)
        cie_pointer = fde_start + 4
        initial_field = _EH_FRAME_ADDRESS + fde_start + 8
        initial_delta = _FUNCTION_ADDRESS - initial_field
        lsda_field = _EH_FRAME_ADDRESS + fde_start + 17
        lsda_delta = _LSDA_ADDRESS - lsda_field
        fde_body = (
            struct.pack("<I", cie_pointer)
            + struct.pack("<i", initial_delta)
            + struct.pack("<i", 0x40)
            + bytes((4,))
            + struct.pack("<i", lsda_delta)
        )
        return cie + cls._entry(fde_body) + b"\x00\x00\x00\x00"

    @staticmethod
    def _entry64(body: bytes) -> bytes:
        return struct.pack("<I", 0xFFFFFFFF) + struct.pack("<Q", len(body)) + body

    @classmethod
    def _build_dwarf64_eh_frame(cls) -> bytes:
        cie_body = struct.pack("<Q", 0) + b"\x01zPLR\x00" + b"\x01\x78\x10" + bytes((3, 0xFF, 0x1B, 0x1B))
        cie = cls._entry64(cie_body)
        fde_start = len(cie)
        cie_pointer = fde_start + 12
        initial_field = _EH_FRAME_ADDRESS + fde_start + 20
        initial_delta = _FUNCTION_ADDRESS - initial_field
        lsda_field = _EH_FRAME_ADDRESS + fde_start + 29
        lsda_delta = _LSDA_ADDRESS - lsda_field
        fde_body = (
            struct.pack("<Q", cie_pointer)
            + struct.pack("<i", initial_delta)
            + struct.pack("<i", 0x40)
            + bytes((4,))
            + struct.pack("<i", lsda_delta)
        )
        return cie + cls._entry64(fde_body) + b"\x00\x00\x00\x00"


class _CountingSectionsElfExceptionBinary(_InMemoryElfExceptionBinary):
    def __init__(self) -> None:
        super().__init__()
        self.section_reads = 0

    def get_sections(self) -> list[dict[str, int | str]]:
        self.section_reads += 1
        return super().get_sections()


class _InMemoryElfTwoCallSiteBinary(_InMemoryElfExceptionBinary):
    def __init__(self) -> None:
        super().__init__()
        self._lsda = bytes((0xFF, 0xFF, 0x01, 0x08, 0x00, 0x04, 0x08, 0x01, 0x08, 0x04, 0x00, 0x00, 0x01, 0x00))


class _InMemoryR2VaddrElfExceptionBinary(_InMemoryElfExceptionBinary):
    def get_sections(self) -> list[dict[str, int | str]]:
        return [
            {"name": ".eh_frame", "vaddr": _EH_FRAME_ADDRESS, "size": len(self._eh_frame)},
            {"name": ".gcc_except_table", "vaddr": _LSDA_ADDRESS, "size": len(self._lsda)},
        ]


class _InMemoryRebasedElfExceptionBinary(_InMemoryElfExceptionBinary):
    def get_sections(self) -> list[dict[str, int | str]]:
        return [
            {"name": ".eh_frame", "addr": _EH_FRAME_ADDRESS, "size": len(self._eh_frame)},
            {"name": ".gcc_except_table", "addr": _REBASED_LSDA_ADDRESS, "size": len(self._lsda)},
        ]

    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _REBASED_LSDA_ADDRESS:
            return self._lsda[:size]
        return super().read_bytes(address, size)


class _InMemoryDwarf64ExceptionBinary(_InMemoryElfExceptionBinary):
    def __init__(self) -> None:
        super().__init__()
        self._eh_frame = self._build_dwarf64_eh_frame()


class _InMemoryMalformedElfExceptionBinary(_InMemoryElfExceptionBinary):
    def __init__(self) -> None:
        super().__init__()
        self._eh_frame = struct.pack("<I", len(self._eh_frame) + 16) + self._eh_frame[4:]


class _InMemorySignalFrameCieBinary(_InMemoryElfExceptionBinary):
    @classmethod
    def _build_eh_frame(cls) -> bytes:
        cie_body = struct.pack("<I", 0) + b"\x01zRS\x00" + b"\x01\x78\x10" + bytes((1, 0x1B))
        return cls._entry(cie_body + b"\x00" * 6) + b"\x00\x00\x00\x00"


class _InMemoryMachoExceptionBinary(_InMemoryElfExceptionBinary):
    def get_arch_info(self) -> dict[str, int | str]:
        return {"format": "Mach-O-64", "bits": 64}

    def get_sections(self) -> list[dict[str, int | str]]:
        return [
            {"name": "__eh_frame", "addr": _EH_FRAME_ADDRESS, "size": len(self._eh_frame)},
            {"name": "__gcc_except_tab", "addr": _LSDA_ADDRESS, "size": len(self._lsda)},
        ]


class _InMemoryMachoCompactUnwindBinary:
    def __init__(self, page_kind: int) -> None:
        self._unwind = self._build_unwind_info(page_kind)

    def get_arch_info(self) -> dict[str, int | str]:
        return {"format": "Mach-O-64", "bits": 64}

    def get_sections(self) -> list[dict[str, int | str]]:
        return [
            {"name": "__text", "addr": _MACHO_TEXT_ADDRESS, "size": 0x2000},
            {"name": "__unwind_info", "addr": _MACHO_UNWIND_ADDRESS, "size": len(self._unwind)},
        ]

    def read_bytes(self, address: int, size: int) -> bytes:
        if address == _MACHO_UNWIND_ADDRESS:
            return self._unwind[:size]
        return b""

    @staticmethod
    def _build_unwind_info(page_kind: int) -> bytes:
        page_offset = 44
        header = struct.pack("<IIII", 1, 16, 0, 20)
        common_encodings = struct.pack("<I", 0x01000000)
        index = struct.pack("<III", 0x1000, page_offset, 0)
        index += struct.pack("<III", 0xFFFFFFFF, 0, 0)
        if page_kind == _MACHO_REGULAR_PAGE_KIND:
            page = struct.pack("<IHH", page_kind, 8, 1) + struct.pack("<II", 0x1000, 0x01000000)
        else:
            page = struct.pack("<IHHHH", page_kind, 12, 1, 16, 1)
            page += struct.pack("<I", 0x01001000) + struct.pack("<I", 0x02000000)
        return header + common_encodings + index + page


class _InMemoryMalformedMachoCompactUnwindBinary(_InMemoryMachoCompactUnwindBinary):
    def __init__(self) -> None:
        super().__init__(_MACHO_REGULAR_PAGE_KIND)
        self._unwind = b"\x00" * 16


def _packed_entry(begin: int, function_length_units: int) -> bytes:
    second = 0x1 | ((function_length_units & 0x7FF) << 2)
    return struct.pack("<II", begin, second)


def test_exception_reader_parses_pe_pdata_entries() -> None:
    pdata = _packed_entry(0x1000, 0x10) + _packed_entry(0x2000, 0x08)
    binary = InMemoryPEPdataBinary(
        bits=32,
        pdata_addr=0x4000,
        pdata_declared_size=len(pdata),
        pdata_bytes=pdata,
    )

    frames = ExceptionInfoReader(binary).read_exception_frames()

    expect(set(frames) == {4096, 8192})
    expect(frames[4096].function_end == 4096 + 16 * 2)
    expect(frames[8192].function_end == 8192 + 8 * 2)


def test_exception_reader_decodes_elf_fde_lsda_and_landing_pad() -> None:
    frames = ExceptionInfoReader(_InMemoryElfExceptionBinary()).read_exception_frames()

    frame = frames[_FUNCTION_ADDRESS]
    expect(frame.function_end == _FUNCTION_ADDRESS + 0x40)
    expect(frame.lsda_address == _LSDA_ADDRESS)
    expect(len(frame.landing_pads) == 1)


def test_exception_reader_retains_bounded_lsda_action_template() -> None:
    frames = ExceptionInfoReader(_InMemoryElfExceptionBinary()).read_exception_frames()

    template = frames[_FUNCTION_ADDRESS].lsda_template
    expect(
        template is not None
        and template.action_table_offset == _LSDA_ACTION_TABLE_OFFSET
        and template.action_and_type_bytes == bytes((0x01, 0x00))
    )


def test_exception_reader_accepts_radare2_vaddr_sections() -> None:
    frames = ExceptionInfoReader(_InMemoryR2VaddrElfExceptionBinary()).read_exception_frames()

    expect(frames[_FUNCTION_ADDRESS].lsda_address == _LSDA_ADDRESS)


def test_exception_reader_caches_sections_during_lsda_parse() -> None:
    binary = _CountingSectionsElfExceptionBinary()

    ExceptionInfoReader(binary).read_exception_frames()

    expect(binary.section_reads == 1)


def test_exception_reader_normalizes_rebased_elf_lsda_pointer() -> None:
    frames = ExceptionInfoReader(_InMemoryRebasedElfExceptionBinary()).read_exception_frames()

    expect(frames[_FUNCTION_ADDRESS].lsda_address == _REBASED_LSDA_ADDRESS)


def test_exception_reader_classifies_elf_landing_pad_action_as_catch() -> None:
    frames = ExceptionInfoReader(_InMemoryElfExceptionBinary()).read_exception_frames()

    expect(frames[_FUNCTION_ADDRESS].landing_pads[0].address == _FUNCTION_ADDRESS + 8)
    expect(frames[_FUNCTION_ADDRESS].landing_pads[0].action == ExceptionAction.CATCH)
    expect(frames[_FUNCTION_ADDRESS].landing_pads[0].metadata["call_site_start"] == _FUNCTION_ADDRESS)


def test_exception_reader_retains_lsda_call_sites_without_landing_pad() -> None:
    frame = ExceptionInfoReader(_InMemoryElfTwoCallSiteBinary()).read_exception_frames()[_FUNCTION_ADDRESS]

    expect(
        [(site.start_address, site.end_address, site.landing_pad, site.action_index) for site in frame.lsda_call_sites]
        == [
            (_FUNCTION_ADDRESS, _FUNCTION_ADDRESS + 4, _FUNCTION_ADDRESS + 8, 1),
            (_FUNCTION_ADDRESS + 8, _FUNCTION_ADDRESS + 12, 0, 0),
        ]
    )


def test_exception_reader_parses_dwarf64_eh_frame_fde_and_landing_pad() -> None:
    frames = ExceptionInfoReader(_InMemoryDwarf64ExceptionBinary()).read_exception_frames()

    frame = frames[_FUNCTION_ADDRESS]
    expect(
        (frame.function_end, frame.lsda_address, len(frame.landing_pads))
        == (_FUNCTION_ADDRESS + 0x40, _LSDA_ADDRESS, 1)
    )


def test_full_cff_unwind_gate_uses_parsed_elf_fde_ranges() -> None:
    binary = _InMemoryElfExceptionBinary()
    sections = binary.get_sections()

    expect(_unwind_overlaps_ranges(binary, sections, [(_FUNCTION_ADDRESS, _FUNCTION_ADDRESS + 1)]))
    expect(not _unwind_overlaps_ranges(binary, sections, [(0x402000, 0x402001)]))


def test_exception_reader_accepts_signal_frame_cie_augmentation() -> None:
    reader = ExceptionInfoReader(_InMemorySignalFrameCieBinary())

    reader.read_exception_frames()

    expect(reader.read_error is None)


def test_exception_reader_parses_macho_regular_compact_unwind_function() -> None:
    frames = ExceptionInfoReader(_InMemoryMachoCompactUnwindBinary(_MACHO_REGULAR_PAGE_KIND)).read_exception_frames()

    expect(frames[_FUNCTION_ADDRESS].function_end == _MACHO_TEXT_ADDRESS + 0x2000)


def test_exception_reader_parses_macho_compressed_compact_unwind_function() -> None:
    frames = ExceptionInfoReader(_InMemoryMachoCompactUnwindBinary(_MACHO_COMPRESSED_PAGE_KIND)).read_exception_frames()

    expect(frames[_FUNCTION_ADDRESS].function_end == _MACHO_TEXT_ADDRESS + 0x2000)


def test_virtualization_unwind_gate_reads_macho_compact_unwind_frames() -> None:
    frames, read_error = _read_exception_frames(
        _InMemoryMachoCompactUnwindBinary(_MACHO_REGULAR_PAGE_KIND),
        "__unwind_info",
    )

    expect(read_error is None and frames is not None and _FUNCTION_ADDRESS in frames)


def test_virtualization_unwind_gate_rejects_malformed_elf_metadata() -> None:
    frames, read_error = _read_exception_frames(_InMemoryMalformedElfExceptionBinary(), ".eh_frame")

    expect(frames == {} and read_error == "ELF .eh_frame contains an invalid entry length")


def test_virtualization_unwind_gate_rejects_malformed_macho_metadata() -> None:
    frames, read_error = _read_exception_frames(
        _InMemoryMalformedMachoCompactUnwindBinary(),
        "__unwind_info",
    )

    expect(frames == {} and read_error == "Mach-O __unwind_info contains no valid function entries")
