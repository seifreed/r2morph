"""Bounded ELF ARM32 A32 evidence for static literal-pool StackStrings calls."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations import stack_strings
from r2morph.mutations.stack_strings import EncodingScheme, StackStringsPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "stack_strings_elf_arm32"
_STRING = b"ARM32 stack string"
_PAGE_SIZE = 0x1000
_ARM32_BITS = 32
_STACK_BASE = 0x70000000
_STACK_SIZE = 0x10000
_RETURN_SENTINEL = 0x500000
_INITIAL_R4 = 0x12345678
_INITIAL_CPSR = 0xA0000010
_PT_LOAD = 1
_ELF32_WORD_SIZE_BYTES = 4
_FAIL_ON_WRITE = 3
_ROLLBACK_WRITE_COUNT = 5


def _elf_load_layout(image: bytes) -> tuple[int, int, list[tuple[int, int, int, int]]]:
    entry = struct.unpack_from("<I", image, 24)[0]
    phoff = struct.unpack_from("<I", image, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 42)
    segments: list[tuple[int, int, int, int]] = []
    for index in range(phnum):
        header = phoff + index * phentsize
        segment_type, file_offset, address, _physical, file_size, memory_size = struct.unpack_from("<6I", image, header)
        if segment_type == _PT_LOAD:
            segments.append((file_offset, address, file_size, memory_size))
    expect(bool(segments), "fixture has no PT_LOAD segments")
    bias = min(address - offset for offset, address, _, _ in segments)
    return entry, bias, segments


def _runtime_address(
    address: int,
    bias: int,
    segments: list[tuple[int, int, int, int]],
) -> int:
    """Normalize radare2's ELF address to the address used by the loader."""
    is_runtime_address = any(
        segment_address <= address < segment_address + memory_size for _, segment_address, _, memory_size in segments
    )
    if is_runtime_address:
        return address
    return address + bias


def _run_elf(image: bytes, consume_address: int) -> tuple[int, tuple[int, ...], bytes]:
    entry, bias, segments = _elf_load_layout(image)
    runtime_consume_address = _runtime_address(consume_address, bias, segments)
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    mapped_pages: set[int] = set()
    for _offset, address, _file_size, memory_size in segments:
        start = address & ~(_PAGE_SIZE - 1)
        end = (address + memory_size + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
        for page in range(start, end, _PAGE_SIZE):
            if page not in mapped_pages:
                emulator.mem_map(page, _PAGE_SIZE, unicorn.UC_PROT_ALL)
                mapped_pages.add(page)
    for file_offset, address, file_size, memory_size in segments:
        emulator.mem_write(address, image[file_offset : file_offset + file_size])
        if memory_size > file_size:
            emulator.mem_write(address + file_size, bytes(memory_size - file_size))

    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, _PAGE_SIZE, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_CPSR, _INITIAL_CPSR)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + _STACK_SIZE - 8)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL)
    emulator.reg_write(unicorn.arm_const.UC_ARM_REG_R4, _INITIAL_R4)
    calls: list[bytes] = []

    def consume_string(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address != runtime_consume_address:
            return
        pointer = int(uc.reg_read(UC_ARM_REG_R0))
        data = bytearray()
        for offset in range(256):
            value = bytes(uc.mem_read(pointer + offset, 1))
            if value == b"\x00":
                break
            data.extend(value)
        else:
            raise AssertionError("callee received a non-terminated string")
        calls.append(bytes(data))
        uc.reg_write(UC_ARM_REG_R0, len(data))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    emulator.hook_add(unicorn.UC_HOOK_CODE, consume_string)
    emulator.emu_start(entry, _RETURN_SENTINEL, count=10000)
    registers = tuple(
        int(emulator.reg_read(register))
        for register in (
            UC_ARM_REG_SP,
            UC_ARM_REG_CPSR,
            *(getattr(unicorn.arm_const, f"UC_ARM_REG_R{index}") for index in range(4, 13)),
            UC_ARM_REG_PC,
        )
    )
    return int(emulator.reg_read(UC_ARM_REG_R0)), registers, calls[0] if calls else b""


@pytest.mark.parametrize(
    ("address", "expected"),
    ((0x100B4, 0x100B4), (0xB4, 0x100B4)),
)
def test_elf_arm32_runtime_address_accepts_rva_and_preferred_va_forms(address: int, expected: int) -> None:
    segments = [(0, 0x10000, 0x1000, 0x1000)]
    expect(_runtime_address(address, 0x10000, segments) == expected)


@pytest.mark.integration
@pytest.mark.parametrize("encoding", (EncodingScheme.XOR_SINGLE, EncodingScheme.ADD_SHIFT))
def test_elf_arm32_a32_stack_strings_rewrites_literal_call_and_preserves_state(
    tmp_path: Path,
    encoding: EncodingScheme,
) -> None:
    pytest.importorskip("unicorn")
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    _entry, _bias, _segments = _elf_load_layout(original)

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        consume = next(function for function in binary.get_functions() if function.get("name") == "sym.consume")
        before = _run_elf(original, int(consume["addr"]))
        mutation = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": encoding, "interleave_junk": False}
        )
        result = mutation.apply(binary)
        records = mutation.get_records()
        binary.save()

    after_image = protected.read_bytes()
    after = _run_elf(after_image, int(consume["addr"]))
    expect(
        architecture.get("format", "").lower().startswith("elf")
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ARM32_BITS
        and architecture.get("endian") == "little",
        f"architecture={architecture}",
    )
    expect(
        result["strings_transformed"] == 1 and len(records) == 1,
        f"result={result}; mutations={records!r}",
    )
    expect(_STRING not in after_image and len(after_image) == len(original), "cleartext/layout check failed")
    expect(before[2] == after[2] == _STRING, f"callee observed before={before[2]!r}, after={after[2]!r}")
    expect(
        before[:2] == after[:2] and before[0] == len(_STRING) and after[1][-1] == _RETURN_SENTINEL,
        f"state changed: {before!r} != {after!r}",
    )


@pytest.mark.integration
def test_elf_arm32_a32_stack_strings_probability_zero_is_full_image_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    monkeypatch.setattr(stack_strings.random, "random", lambda: 0.0)
    mutation = StackStringsPass(
        {"probability": 0.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        binary.save()

    expect(result["strings_found"] == 1 and result["strings_transformed"] == 0, result)
    expect(mutation.get_records() == [] and protected.read_bytes() == original, "zero probability changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("encoding", (EncodingScheme.PLAIN, EncodingScheme.XOR_ROLLING))
def test_elf_arm32_a32_unsupported_encodings_leave_file_unchanged(
    tmp_path: Path,
    encoding: EncodingScheme,
) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": encoding, "interleave_junk": False}
        ).apply(binary)
    expect(result["strings_transformed"] == 0 and protected.read_bytes() == original, result)


@pytest.mark.integration
@pytest.mark.parametrize(
    "unsupported_layout",
    ("pie", "relocation", "unwind", "arm_exidx_phdr", "gnu_eh_frame_phdr"),
)
def test_elf_arm32_a32_unsupported_loader_contract_is_rejected_without_writes(
    tmp_path: Path, unsupported_layout: str
) -> None:
    protected = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    if unsupported_layout == "pie":
        struct.pack_into("<H", image, 16, 3)
    elif unsupported_layout == "relocation":
        section_offset = struct.unpack_from("<I", image, 32)[0]
        section_size, section_count = struct.unpack_from("<HH", image, 46)
        section_index = next(
            index
            for index in range(1, section_count)
            if struct.unpack_from("<I", image, section_offset + index * section_size + 4)[0] not in {4, 9, 19}
        )
        section = section_offset + section_index * section_size
        struct.pack_into("<I", image, section + 4, 9)
        struct.pack_into("<I", image, section + 20, _ELF32_WORD_SIZE_BYTES)
    elif unsupported_layout == "unwind":
        section_offset = struct.unpack_from("<I", image, 32)[0]
        section_size, section_count, string_index = struct.unpack_from("<HHH", image, 46)
        string_header = section_offset + string_index * section_size
        string_offset, string_size = struct.unpack_from("<II", image, string_header + 16)
        names = image[string_offset : string_offset + string_size]
        section = next(
            section_offset + index * section_size
            for index in range(section_count)
            if names[struct.unpack_from("<I", image, section_offset + index * section_size)[0] :].startswith(
                b".rodata\0"
            )
        )
        struct.pack_into("<I", image, section + 4, 0x70000001)
    else:
        program_offset = struct.unpack_from("<I", image, 28)[0]
        program_entry_size, program_count = struct.unpack_from("<HH", image, 42)
        program_header = next(
            program_offset + index * program_entry_size
            for index in range(program_count)
            if struct.unpack_from("<I", image, program_offset + index * program_entry_size)[0] not in {1, 2, 3}
        )
        program_type = 0x70000001 if unsupported_layout == "arm_exidx_phdr" else 0x6474E550
        struct.pack_into("<I", image, program_header, program_type)
        struct.pack_into("<I", image, 32, 0)
        struct.pack_into("<HHH", image, 46, 0, 0, 0)
    protected.write_bytes(image)
    original = protected.read_bytes()
    with Binary(protected, writable=True) as binary:
        result = StackStringsPass({"probability": 1.0, "seed": 20261207}).apply(binary)
    expect(
        result["transformation_status"] == "unsupported-target" and protected.read_bytes() == original,
        f"layout={unsupported_layout}, result={result}",
    )


@pytest.mark.integration
@pytest.mark.parametrize("lr_use", (bytes.fromhex("0e30a0e1"), bytes.fromhex("04e02de5")))
def test_elf_arm32_a32_callee_that_reads_or_saves_lr_is_rejected_without_writes(
    tmp_path: Path,
    lr_use: bytes,
) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        consume = next(function for function in binary.get_functions() if function.get("name") == "sym.consume")
        expect(binary.write_bytes(int(consume["addr"]), lr_use))
        binary.save()
    original = protected.read_bytes()
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["strings_transformed"] == 0 and protected.read_bytes() == original, result)


@pytest.mark.integration
def test_elf_arm32_a32_install_failure_restores_all_file_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    mutation = StackStringsPass(
        {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes
        calls = 0

        def fail_entry_patch(address: int, data: bytes) -> bool:
            nonlocal calls
            calls += 1
            if calls == _FAIL_ON_WRITE:
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_patch)
        result = mutation.apply(binary)
        binary.save()
    expect(result["strings_transformed"] == 0 and not mutation.get_records(), result)
    expect(calls >= _ROLLBACK_WRITE_COUNT and protected.read_bytes() == original, f"write count={calls}")


@pytest.mark.integration
def test_elf_arm32_a32_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    mutation = StackStringsPass(
        {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    validation_records: list[dict[str, Any]] = []

    def reject_mutation(_binary: Any, record: dict[str, Any]) -> Any:
        validation_records.append(record)
        return SimpleNamespace(passed=False)

    mutation.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=reject_mutation))
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        binary.save()

    expect(len(validation_records) == 1, f"validation records={validation_records!r}")
    expect(result["strings_transformed"] == 0 and mutation.get_records() == [], result)
    expect(protected.read_bytes() == original, "validation rejection left ELF ARM32 bytes modified")


@pytest.mark.integration
def test_elf_arm32_a32_validation_exception_restores_full_image(tmp_path: Path) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    mutation = StackStringsPass(
        {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise LookupError("injected ELF ARM32 stack-string validation failure")

    mutation.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=fail_validation))
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(LookupError, match="injected ELF ARM32 stack-string validation failure"):
            mutation.apply(binary)
        binary.save()

    expect(mutation.get_records() == [], "validation exception left a provisional mutation record")
    expect(protected.read_bytes() == original, "validation exception left ELF ARM32 bytes modified")
