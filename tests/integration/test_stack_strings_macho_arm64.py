"""Bounded Mach-O ARM64 StackStrings evidence using a checked-in fixture and Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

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
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x8000
_ENTRY = 0x378
_STRING = b"stack-string-macho-arm64"


def _run_image(image: bytes, sections: list[dict[str, int | str]]) -> tuple[int, int, int, int]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(0, _IMAGE_SIZE, UC_PROT_ALL)
    for section in sections:
        file_offset = int(section["paddr"])
        address = int(section["vaddr"])
        size = int(section["size"])
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM64_REG_X30, _RETURN_SENTINEL)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_ENTRY, _RETURN_SENTINEL, count=10000)
    return (
        emulator.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
    )


@pytest.mark.integration
def test_macho_arm64_stack_strings_mutates_literal_and_preserves_emulated_result(tmp_path: Path) -> None:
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
@pytest.mark.parametrize("encoding", [EncodingScheme.PLAIN, EncodingScheme.XOR_ROLLING])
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
