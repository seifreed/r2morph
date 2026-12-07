"""Bounded PE32+ ARM64 stack-string evidence using Unicorn emulation."""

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
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_stack_strings.exe"
_FIXTURE_SHA256 = "1ede01533457b18f6eed79487f84fedfbe4f8ffd8dc8ded3dfff7174d4581f17"
_IMAGE_BASE_RVA = 0x1000
_IMAGE_SIZE = 0x4000
_IMAGE_BASE = 0x140000000
_ARM64_BITS = 64
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x8000
_STRING = b"stack-string-pe-arm64"


def _run_image(image: bytes, sections: list[dict[str, int | str]]) -> tuple[int, int, int, int]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, UC_PROT_ALL)
    for section in sections:
        if section.get("name") not in {".text", ".rdata", ".cave"}:
            continue
        file_offset, address, size = (
            int(section["paddr"]),
            pe_arm64_va(int(section["vaddr"])),
            int(section["size"]),
        )
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM64_REG_X30, _RETURN_SENTINEL)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_IMAGE_BASE + _IMAGE_BASE_RVA, _RETURN_SENTINEL, count=10000)
    return (
        emulator.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
    )


@pytest.mark.integration
def test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result(tmp_path: Path) -> None:
    original = _FIXTURE
    protected = tmp_path / "stack_strings_pe_arm64_mutated.exe"
    shutil.copy2(original, protected)
    before_bytes = original.read_bytes()
    expect(hashlib.sha256(before_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 StackStrings fixture changed")

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        rdata = next(section for section in sections if section.get("name") == ".rdata")
        cave = next(section for section in sections if section.get("name") == ".cave")
        text_start = int(text["vaddr"])
        for address in (0x1000, 0x1018):
            binary.r2.cmd(f"af @ {pe_arm64_address(address, text_start)}")
        before = _run_image(before_bytes, sections)
        result = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        ).apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    with Binary(protected) as binary:
        binary.analyze("aa")
        reopened = binary.get_arch_info()
    after = _run_image(after_bytes, sections)

    changed = {index for index, (old, new) in enumerate(zip(before_bytes, after_bytes, strict=False)) if old != new}
    text_start, text_end = int(text["paddr"]), int(text["paddr"]) + int(text["size"])
    data_start, data_end = int(rdata["paddr"]), int(rdata["paddr"]) + int(rdata["size"])
    cave_start, cave_end = int(cave["paddr"]), int(cave["paddr"]) + int(cave["size"])
    expect(
        architecture.get("format") == "PE32+"
        and architecture.get("machine") == "ARM64"
        and architecture.get("bits") == _ARM64_BITS,
        f"architecture={architecture}",
    )
    expect(result["strings_transformed"] == 1 and changed, f"result={result}")
    expect(
        all(
            text_start <= offset < text_end or data_start <= offset < data_end or cave_start <= offset < cave_end
            for offset in changed
        )
    )
    expect(_STRING not in after_bytes and b"\x00" + _STRING + b"\x00" not in after_bytes)
    expect(after == before and after[0] == sum(_STRING), f"before={before}, after={after}")
    expect(reopened.get("format") == "PE32+" and reopened.get("machine") == "ARM64")
