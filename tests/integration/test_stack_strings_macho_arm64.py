"""Bounded Mach-O ARM64 StackStrings evidence using a checked-in fixture and Unicorn."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_NZCV, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import EncodingScheme, StackStringsPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm64_stack_strings"
_FIXTURE_SHA256 = "529ad550a6272bcb47480a8557eac7715c36d6006981164294f993b9e956a5dc"
_IMAGE_SIZE = 0x10000
_ARM64_BITS = 64
_MACHO64_HEADER_SIZE = 32
_MACHO_LOAD_COMMAND_HEADER_SIZE = 8
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_SEGMENT_64_COMMAND_SIZE = 72
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x8000
_ENTRY = 0x378
_STRING = b"stack-string-macho-arm64"


def _preferred_image_base(image: bytes) -> int:
    """Read the preferred __TEXT base used to normalize radare2 section addresses."""
    if len(image) < _MACHO64_HEADER_SIZE or image[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("expected a little-endian 64-bit Mach-O image")
    _magic, _cpu, _subtype, _filetype, command_count, command_bytes, _flags, _reserved = struct.unpack_from(
        "<IiiIIIII", image
    )
    commands_end = _MACHO64_HEADER_SIZE + command_bytes
    cursor = _MACHO64_HEADER_SIZE
    for _ in range(command_count):
        if cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE > min(commands_end, len(image)):
            raise ValueError("truncated Mach-O load command")
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE or cursor + command_size > min(commands_end, len(image)):
            raise ValueError("invalid Mach-O load command size")
        if command == _MACHO_LC_SEGMENT_64 and command_size >= _MACHO_SEGMENT_64_COMMAND_SIZE:
            segment_name, vmaddr, _vmsize, fileoff = struct.unpack_from(
                "<16sQQQ", image, cursor + _MACHO_LOAD_COMMAND_HEADER_SIZE
            )
            if segment_name.split(b"\0", 1)[0] == b"__TEXT" and vmaddr >= fileoff:
                return vmaddr - fileoff
        cursor += command_size
    raise ValueError("Mach-O image has no valid __TEXT segment")


def _run_image(image: bytes, sections: list[dict[str, int | str]]) -> tuple[int, int, int, int]:
    runtime_base = _preferred_image_base(image)
    return_sentinel = runtime_base + _RETURN_SENTINEL
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(runtime_base, _IMAGE_SIZE, UC_PROT_ALL)
    for section in sections:
        file_offset = int(section["paddr"])
        address = int(section["vaddr"])
        if address < runtime_base:
            address += runtime_base
        size = int(section["size"])
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM64_REG_X30, return_sentinel)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(runtime_base + _ENTRY, return_sentinel, count=10000)
    return (
        emulator.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
    )


@pytest.mark.integration
@pytest.mark.parametrize("without_xrefs", [False, True], ids=["radare2-xrefs", "instruction-fallback"])
def test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, without_xrefs: bool
) -> None:
    protected = tmp_path / "stack_strings_macho_arm64_mutated"
    shutil.copy2(_FIXTURE, protected)
    before_bytes = protected.read_bytes()
    expect(hashlib.sha256(before_bytes).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture changed")

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section["name"].endswith(".__text"))
        cave = next(section for section in sections if section["name"].endswith(".__cave"))
        cstring = next(section for section in sections if section["name"].endswith(".__cstring"))
        before = _run_image(before_bytes, sections)
        image_base = _preferred_image_base(before_bytes)
        original_disasm = binary.get_function_disasm

        def preferred_va_disasm(address: int) -> list[dict[str, Any]]:
            instructions = original_disasm(address)
            for instruction in instructions:
                pointer = instruction.get("ptr")
                if instruction.get("disasm", "").startswith("adr x0,") and isinstance(pointer, int):
                    # Source-built radare2 may already return a preferred VA.
                    instruction["ptr"] = pointer if pointer >= image_base else pointer + image_base
            return instructions

        monkeypatch.setattr(binary, "get_function_disasm", preferred_va_disasm)
        if without_xrefs:
            monkeypatch.setattr(binary, "get_xrefs_to", lambda _address: [])
        result = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        ).apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    with Binary(protected, writable=False) as binary:
        binary.analyze("aaa")
        reopened = binary.get_arch_info()
    after = _run_image(after_bytes, sections)

    changed = {index for index, (old, new) in enumerate(zip(before_bytes, after_bytes, strict=False)) if old != new}
    text_start, text_end = int(text["paddr"]), int(text["paddr"]) + int(text["size"])
    cave_start, cave_end = int(cave["paddr"]), int(cave["paddr"]) + int(cave["size"])
    string_start, string_end = int(cstring["paddr"]), int(cstring["paddr"]) + int(cstring["size"])
    expect(
        architecture.get("format") == "MACH064"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ARM64_BITS
        and architecture.get("endian") == "little",
        f"architecture={architecture}",
    )
    expect(result["strings_transformed"] == 1 and changed, f"result={result}")
    expect(
        all(
            text_start <= offset < text_end or cave_start <= offset < cave_end or string_start <= offset < string_end
            for offset in changed
        ),
        f"unexpected changed offsets: {sorted(changed)}",
    )
    expect(_STRING not in after_bytes, "the original string literal remains in the Mach-O image")
    expect(after == before and after[0] == sum(_STRING), f"before={before}, after={after}")
    expect(reopened.get("format") == "MACH064" and reopened.get("bits") == _ARM64_BITS)


@pytest.mark.integration
def test_macho_arm64_stack_strings_emulator_normalizes_rva_and_preferred_va_sections() -> None:
    image = _FIXTURE.read_bytes()
    with Binary(_FIXTURE, writable=False) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
    runtime_base = _preferred_image_base(image)
    preferred_va_sections = [
        {
            **section,
            "vaddr": (
                int(section["vaddr"]) if int(section["vaddr"]) >= runtime_base else runtime_base + int(section["vaddr"])
            ),
        }
        for section in sections
    ]
    expect(
        _run_image(image, sections) == _run_image(image, preferred_va_sections),
        "Mach-O ARM64 section address domain changed emulated behavior",
    )


@pytest.mark.integration
@pytest.mark.parametrize(
    "encoding",
    [EncodingScheme.PLAIN, EncodingScheme.XOR_ROLLING],
    ids=["plain", "xor-rolling"],
)
def test_macho_arm64_unsupported_encodings_leave_image_unchanged(tmp_path: Path, encoding: str) -> None:
    protected = tmp_path / f"stack_strings_macho_arm64_{encoding}"
    shutil.copy2(_FIXTURE, protected)
    original = protected.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM64 fixture changed")

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": encoding, "interleave_junk": False}
        ).apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, f"unexpected mutation result: {result}")
    expect(protected.read_bytes() == original, f"unsupported {encoding} changed the Mach-O image")


@pytest.mark.integration
def test_macho_arm64_stack_strings_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 0.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0 and result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained stack-string records")
    expect(protected.read_bytes() == original, "probability-zero run changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm64_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    write = Binary.write_bytes
    injected = False

    def partial_write(binary: Binary, address: int, data: bytes) -> bool:
        nonlocal injected
        previous = binary.read_bytes(address, len(data))
        difference = next(
            (index for index, (old, new) in enumerate(zip(previous, data, strict=True)) if old != new),
            None,
        )
        if not injected and difference is not None:
            injected = True
            partial = data[: difference + 1]
            expect(write(binary, address, partial), "injected partial write did not modify the Mach-O image")
            return False
        return write(binary, address, data)

    monkeypatch.setattr(Binary, "write_bytes", partial_write)
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "stack-string rewrite did not reach the partial-write injection")
    expect(result["strings_transformed"] == 0 and result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained stack-string records")
    expect(protected.read_bytes() == original, "partial-write rollback changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm64_stack_strings_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: Any, record: dict[str, Any]) -> SimpleNamespace:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_validation)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the Mach-O ARM64 stack-string mutation")
    expect(result["strings_transformed"] == 0 and result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained stack-string records")
    expect(protected.read_bytes() == original, "validator rejection changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm64_stack_strings_validator_exception_restores_full_image(tmp_path: Path) -> None:
    protected = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, protected)
    original = protected.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Any, record: dict[str, Any]) -> None:
        validations.append(record)
        raise OSError("injected validation failure")

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(validate_mutation=fail_validation),
        rollback_policy="fail-fast",
    )
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the Mach-O ARM64 stack-string mutation")
    expect(not mutation_pass.get_records(), "validator exception retained stack-string records")
    expect(protected.read_bytes() == original, "validator exception changed the complete Mach-O image")
