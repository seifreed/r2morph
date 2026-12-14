"""Execution and installation checks for the isolated IA-32 VM backend."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.mutations.code_virtualization_x86_32 import (
    build_x86_32_blob,
    encode_mov_eax_bytecode,
    find_fixed_image_cave,
    fixed_image_runtime_bias,
    install_blob,
)
from tests.utils.assertions import expect

FIXTURES = Path(__file__).parents[1] / "fixtures"
_EXPECTED_RETURN = 42
_PE_TEXT_START = 0x1000
_ENTRY_BYTES = b"\xb8\x0b\0\0\0\xb8\x2a\0\0\0"
_EXPECTED_VIRTUALIZED_INSTRUCTIONS = 2
_EXPECTED_TOTAL_FUNCTION_INSTRUCTIONS = 3
_MAX_PREVIEW_FUNCTIONS = 3
_POST_INSTALL_VERIFICATION_READ = 2
_PE_FIXTURE_SHA256 = "4b73666b65a24dba3746dd11b0ae6d9acd17308a3f7fff734cd05ade3b4f40a3"
TARGETS = (
    "code_virtualization_pe_x86.exe",
    "code_virtualization_macho_i386",
    "code_virtualization_elf_x86_32",
)


def _copy_fixture(filename: str, destination: Path) -> None:
    fixture = FIXTURES / filename
    if filename == "code_virtualization_pe_x86.exe":
        digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
        expect(digest == _PE_FIXTURE_SHA256, f"unexpected PE32 x86 fixture SHA-256: {digest}")
    shutil.copyfile(fixture, destination)


def _unicorn():
    unicorn = pytest.importorskip("unicorn")
    constants = pytest.importorskip("unicorn.x86_const")
    return unicorn, constants


def _run_blob(blob: bytes, entry: int, continuation: int) -> tuple[int, dict[int, int]]:
    return _run_segments(((entry, blob),), entry, continuation)


def _run_segments(segments: tuple[tuple[int, bytes], ...], entry: int, continuation: int) -> tuple[int, dict[int, int]]:
    unicorn, regs = _unicorn()
    engine = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    base = min(address for address, _ in segments) & ~0xFFF
    end = max(*(address + len(data) for address, data in segments), continuation + 1)
    engine.mem_map(base, ((end - base + 0xFFF) // 0x1000) * 0x1000)
    for address, data in segments:
        engine.mem_write(address, data)
    stack = 0x300000
    engine.mem_map(stack, 0x1000)
    values = {
        regs.UC_X86_REG_EBX: 0x1234,
        regs.UC_X86_REG_ECX: 0x2345,
        regs.UC_X86_REG_EDX: 0x3456,
        regs.UC_X86_REG_ESI: 0x4567,
        regs.UC_X86_REG_EDI: 0x5678,
        regs.UC_X86_REG_EBP: 0x6789,
        regs.UC_X86_REG_ESP: stack + 0x800,
        regs.UC_X86_REG_EFLAGS: 0x602,
    }
    for register, value in values.items():
        engine.reg_write(register, value)
    engine.emu_start(entry, continuation, count=1000)
    preserved = {register: engine.reg_read(register) for register in values}
    return engine.reg_read(regs.UC_X86_REG_EAX), preserved


def _entry_address(binary: Binary) -> int:
    """Find the pinned MOV sequence in R2's own executable-section address space."""
    image = Path(binary.path).read_bytes()
    matches = []
    for section in binary.get_sections():
        if "x" not in str(section.get("perm", "")).lower():
            continue
        file_offset = int(section.get("paddr", -1))
        size = min(int(section.get("size", 0)), len(image) - file_offset)
        if file_offset < 0 or size < len(_ENTRY_BYTES):
            continue
        offset = image.find(_ENTRY_BYTES, file_offset, file_offset + size)
        if offset >= 0:
            matches.append(int(section["vaddr"]) + offset - file_offset)
    expect(len(matches) == 1, f"expected one pinned IA-32 entry, found {matches}")
    return matches[0]


def test_mov_eax_vm_executes_with_abi_and_flags_preserved() -> None:
    entry, continuation = 0x100000, 0x101000
    result, state = _run_blob(build_x86_32_blob(entry, continuation, (11, 42)), entry, continuation)

    expect(result == _EXPECTED_RETURN)
    expect(tuple(state.values()) == (0x1234, 0x2345, 0x3456, 0x4567, 0x5678, 0x6789, 0x300800, 0x602))


def test_bytecode_rejects_empty_or_out_of_range_operations() -> None:
    with pytest.raises(ValueError):
        encode_mov_eax_bytecode(())
    with pytest.raises(ValueError):
        encode_mov_eax_bytecode((1 << 32,))


@pytest.mark.parametrize("filename", TARGETS)
def test_fixed_image_cave_and_installation_on_supported_ia32_images(filename: str, tmp_path: Path) -> None:
    path = tmp_path / filename
    _copy_fixture(filename, path)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        cave = find_fixed_image_cave(binary)
        expect(cave is not None)
        runtime_bias = fixed_image_runtime_bias(binary)
        expect(runtime_bias is not None)
        original = binary.read_bytes(target, 10)
        expect(original == _ENTRY_BYTES)
        runtime_cave = cave[0] + runtime_bias
        runtime_continuation = target + 10 + runtime_bias
        blob = build_x86_32_blob(runtime_cave, runtime_continuation, (11, 42))
        expect(install_blob(binary, target, original, cave, blob))
        expect(binary.read_bytes(cave[0], len(blob)) == blob)
        expect(binary.read_bytes(target, 5) == b"\xe9" + (cave[0] - target - 5).to_bytes(4, "little", signed=True))
        result, _ = _run_segments(
            (
                (target + runtime_bias, binary.read_bytes(target, 5)),
                (runtime_cave, binary.read_bytes(cave[0], len(blob))),
            ),
            target + runtime_bias,
            runtime_continuation,
        )
        expect(result == _EXPECTED_RETURN)


class _FailingBinary:
    def __init__(self) -> None:
        self.memory = {0x1000: b"\xb8\x0b\0\0\0\xb8\x2a\0\0\0", 0x2000: b"\x90" * 64}
        self.failed = False

    def read_bytes(self, address: int, size: int) -> bytes:
        return self.memory[address][:size]

    def write_bytes(self, address: int, data: bytes) -> bool:
        if address == _PE_TEXT_START and not self.failed:
            self.failed = True
            return False
        self.memory[address] = data + self.memory[address][len(data) :]
        return True


def test_installation_rolls_back_both_sites_when_trampoline_write_fails() -> None:
    binary = _FailingBinary()
    original = binary.read_bytes(0x1000, 10)
    cave_original = binary.read_bytes(0x2000, 64)
    blob = build_x86_32_blob(0x2000, 0x100A, (11, 42))

    expect(not install_blob(binary, _PE_TEXT_START, original, (0x2000, 64), blob))
    expect(binary.read_bytes(_PE_TEXT_START, 10) == original)
    expect(binary.read_bytes(0x2000, 64) == cave_original)


@pytest.mark.parametrize("filename", TARGETS)
def test_public_pass_proves_and_virtualizes_complete_ia32_function(filename: str, tmp_path: Path) -> None:
    path = tmp_path / filename
    _copy_fixture(filename, path)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        original_body = binary.read_bytes(target, 10)
        expect(original_body == _ENTRY_BYTES)
        cave = find_fixed_image_cave(binary)
        runtime_bias = fixed_image_runtime_bias(binary)
        expect(cave is not None and runtime_bias is not None)
        pass_ = CodeVirtualizationPass(config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31})
        result = pass_.apply(binary)

        expect(result["functions_virtualized"] == 1)
        expect(result["total_instructions"] == _EXPECTED_VIRTUALIZED_INSTRUCTIONS)
        records = pass_.get_records()
        expect(len(records) == 1)
        expect(records[0].metadata["candidate_proof"] == "complete_single_block_mov_eax_imm32_return")
        expect(records[0].metadata["function_instruction_count"] == _EXPECTED_TOTAL_FUNCTION_INSTRUCTIONS)
        expect(records[0].metadata["runtime_base"] == runtime_bias)
        runtime_cave = cave[0] + runtime_bias
        result_eax, preserved = _run_segments(
            (
                (target + runtime_bias, binary.read_bytes(target, 5)),
                (runtime_cave, binary.read_bytes(cave[0], records[0].metadata["bytecode_size"] + 44)),
            ),
            target + runtime_bias,
            target + runtime_bias + 10,
        )
        expect(result_eax == _EXPECTED_RETURN)
        original_eax, original_preserved = _run_segments(
            ((target + runtime_bias, original_body),),
            target + runtime_bias,
            target + runtime_bias + len(original_body),
        )
        expect(original_eax == result_eax == _EXPECTED_RETURN)
        expect(preserved == original_preserved, "public VM install changed modeled IA-32 registers or flags")


def test_public_pass_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    path = tmp_path / "code_virtualization_pe_x86.exe"
    _copy_fixture(path.name, path)
    original_image = path.read_bytes()
    with Binary(path, writable=True) as binary:
        pass_ = CodeVirtualizationPass(config={"probability": 0.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31})
        result = pass_.apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(pass_.get_records() == [])
    expect(path.read_bytes() == original_image, "probability zero changed the PE32 image")


@pytest.mark.parametrize("filename", TARGETS)
def test_public_pass_rejects_relocatable_or_referenced_cave_images(
    filename: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / filename
    _copy_fixture(filename, path)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        original = binary.read_bytes(target, 10)
        cave = find_fixed_image_cave(binary)
        expect(cave is not None)
        real_cmdj = binary.r2.cmdj

        def xref_into_candidate_cave(command: str, *args: object, **kwargs: object) -> object:
            value = real_cmdj(command, *args, **kwargs)
            if command == "axlj" and isinstance(value, list):
                return [*value, {"to": cave[0]}]
            return value

        monkeypatch.setattr(binary.r2, "cmdj", xref_into_candidate_cave)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)

        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(target, 10) == original)


@pytest.mark.parametrize("filename", TARGETS)
def test_public_pass_rejects_relocatable_loader_targets(filename: str, tmp_path: Path) -> None:
    path = tmp_path / filename
    image = bytearray((FIXTURES / filename).read_bytes())
    if filename.endswith(".exe"):
        pe_offset = int.from_bytes(image[0x3C:0x40], "little")
        optional_header = pe_offset + 24
        dll_characteristics = int.from_bytes(image[optional_header + 70 : optional_header + 72], "little")
        image[optional_header + 70 : optional_header + 72] = (dll_characteristics | 0x40).to_bytes(2, "little")
    elif filename == "code_virtualization_elf_x86_32":
        image[16:18] = (3).to_bytes(2, "little")  # ET_DYN/PIE is not supported.
    else:
        macho_flags = int.from_bytes(image[24:28], "little")
        image[24:28] = (macho_flags | 0x00200000).to_bytes(4, "little")
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        original = binary.read_bytes(target, 10)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)

        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(target, 10) == original)


def test_public_pass_rejects_elf_interpreter_loader_without_writes(tmp_path: Path) -> None:
    path = tmp_path / "code_virtualization_elf_x86_32"
    image = bytearray((FIXTURES / path.name).read_bytes())
    program_header_offset = int.from_bytes(image[28:32], "little")
    image[program_header_offset : program_header_offset + 4] = (3).to_bytes(4, "little")  # PT_INTERP
    path.write_bytes(image)
    path.chmod(0o755)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        original = binary.read_bytes(target, 10)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(target, 10) == original)


@pytest.mark.parametrize("segment_flags", (4, 5))
def test_public_pass_rejects_elf_text_alias_without_writes(segment_flags: int, tmp_path: Path) -> None:
    path = tmp_path / "code_virtualization_elf_x86_32"
    image = bytearray((FIXTURES / path.name).read_bytes())
    program_offset = struct.unpack_from("<I", image, 28)[0]
    program_entry_size, program_count = struct.unpack_from("<HH", image, 42)
    section_offset = struct.unpack_from("<I", image, 32)[0]
    section_entry_size, section_count, string_index = struct.unpack_from("<HHH", image, 46)
    string_header = section_offset + string_index * section_entry_size
    string_offset, string_size = struct.unpack_from("<II", image, string_header + 16)
    names = image[string_offset : string_offset + string_size]
    text_header = next(
        section_offset + index * section_entry_size
        for index in range(section_count)
        if names[struct.unpack_from("<I", image, section_offset + index * section_entry_size)[0] :].startswith(
            b".text\0"
        )
    )
    text_address, text_file_offset, text_size = struct.unpack_from("<III", image, text_header + 12)
    note_header = next(
        program_offset + index * program_entry_size
        for index in range(program_count)
        if struct.unpack_from("<I", image, program_offset + index * program_entry_size)[0] not in {1, 2, 3}
    )
    struct.pack_into(
        "<IIIIIIII",
        image,
        note_header,
        1,
        text_file_offset,
        text_address + 0x100000,
        text_address + 0x100000,
        text_size,
        text_size,
        segment_flags,
        0x1000,
    )
    path.write_bytes(image)
    path.chmod(0o755)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)
        expect(result["functions_virtualized"] == 0)
    expect(path.read_bytes() == before)


def test_public_pass_rejects_elf_page_rounded_text_alias_without_writes(tmp_path: Path) -> None:
    path = tmp_path / "code_virtualization_elf_x86_32"
    image = bytearray((FIXTURES / path.name).read_bytes())
    program_offset = struct.unpack_from("<I", image, 28)[0]
    program_entry_size, program_count = struct.unpack_from("<HH", image, 42)
    section_offset = struct.unpack_from("<I", image, 32)[0]
    section_entry_size, section_count, string_index = struct.unpack_from("<HHH", image, 46)
    string_header = section_offset + string_index * section_entry_size
    string_offset, string_size = struct.unpack_from("<II", image, string_header + 16)
    names = image[string_offset : string_offset + string_size]
    text_header = next(
        section_offset + index * section_entry_size
        for index in range(section_count)
        if names[struct.unpack_from("<I", image, section_offset + index * section_entry_size)[0] :].startswith(
            b".text\0"
        )
    )
    text_address, text_file_offset = struct.unpack_from("<II", image, text_header + 12)
    alias_header = next(
        program_offset + index * program_entry_size
        for index in range(program_count)
        if struct.unpack_from("<I", image, program_offset + index * program_entry_size)[0] not in {1, 2, 3}
    )
    file_offset = (text_file_offset & ~0xFFF) + 0xCC
    virtual_address = (text_address & ~0xFFF) + 0x100000 + 0xCC
    struct.pack_into(
        "<IIIIIIII",
        image,
        alias_header,
        1,
        file_offset,
        virtual_address,
        virtual_address,
        1,
        1,
        5,
        0x1000,
    )
    path.write_bytes(image)
    path.chmod(0o755)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)
        expect(result["functions_virtualized"] == 0)
    expect(path.read_bytes() == before)


@pytest.mark.parametrize("alignment_case", ("non_power_of_two", "incongruent"))
def test_public_pass_rejects_malformed_elf_load_alignment_without_writes(alignment_case: str, tmp_path: Path) -> None:
    path = tmp_path / "code_virtualization_elf_x86_32"
    image = bytearray((FIXTURES / path.name).read_bytes())
    program_offset = struct.unpack_from("<I", image, 28)[0]
    program_entry_size, program_count = struct.unpack_from("<HH", image, 42)
    load_header = next(
        program_offset + index * program_entry_size
        for index in range(program_count)
        if struct.unpack_from("<I", image, program_offset + index * program_entry_size)[0] == 1
    )
    if alignment_case == "non_power_of_two":
        struct.pack_into("<I", image, load_header + 28, 3)
    else:
        virtual_address = struct.unpack_from("<I", image, load_header + 8)[0]
        struct.pack_into("<I", image, load_header + 8, virtual_address + 1)
        struct.pack_into("<I", image, load_header + 28, 0x1000)
    path.write_bytes(image)
    path.chmod(0o755)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)
        expect(result["functions_virtualized"] == 0)
    expect(path.read_bytes() == before)


@pytest.mark.parametrize("filename", TARGETS)
def test_public_pass_rolls_back_after_trampoline_write_failure(
    filename: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / filename
    _copy_fixture(filename, path)
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        cave = find_fixed_image_cave(binary)
        expect(cave is not None)
        original = binary.read_bytes(target, 10)
        cave_original = binary.read_bytes(cave[0], 128)
        real_write = binary.write_bytes
        failed_once = False

        def fail_trampoline_once(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if address == target and not failed_once:
                failed_once = True
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_trampoline_once)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)

        expect(failed_once)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(target, 10) == original)
        expect(binary.read_bytes(cave[0], 128) == cave_original)


@pytest.mark.parametrize("filename", TARGETS)
@pytest.mark.parametrize("verification_failure", ("corrupt", "raise"))
def test_public_pass_rolls_back_both_sites_after_post_install_read_failure(
    filename: str,
    verification_failure: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / filename
    _copy_fixture(filename, path)
    original_image = path.read_bytes()
    with Binary(path, writable=True) as binary:
        target = _entry_address(binary)
        cave = find_fixed_image_cave(binary)
        expect(cave is not None)
        original_body = binary.read_bytes(target, 10)
        original_cave = binary.read_bytes(cave[0], 128)
        real_read = binary.read_bytes
        real_write = binary.write_bytes
        trampoline_written = False
        trampoline_reads = 0

        def mark_trampoline_write(address: int, data: bytes) -> bool:
            nonlocal trampoline_written
            result = real_write(address, data)
            if address == target and data.startswith(b"\xe9") and result:
                trampoline_written = True
            return result

        def fail_post_install_read(address: int, size: int) -> bytes:
            nonlocal trampoline_reads
            if trampoline_written and address == target and size == len(original_body):
                trampoline_reads += 1
                if trampoline_reads == _POST_INSTALL_VERIFICATION_READ:
                    if verification_failure == "raise":
                        raise OSError("injected post-install read failure")
                    return b"\xcc" * size
            return real_read(address, size)

        monkeypatch.setattr(binary, "write_bytes", mark_trampoline_write)
        monkeypatch.setattr(binary, "read_bytes", fail_post_install_read)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": _MAX_PREVIEW_FUNCTIONS, "seed": 31}
        ).apply(binary)

        expect(trampoline_written)
        expect(trampoline_reads >= _POST_INSTALL_VERIFICATION_READ)
        expect(result["functions_virtualized"] == 0)
        expect(binary.read_bytes(target, len(original_body)) == original_body)
        expect(binary.read_bytes(cave[0], len(original_cave)) == original_cave)
    expect(path.read_bytes() == original_image)
