"""Bounded emulation evidence for API hashing through PE AArch64 imports."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_pe_arm64.exe"
_FIXTURE_SHA256 = "b7af32dbebc0ba787600b80c8c7eca9deb723a61be7d346d15e868a8fc4f7f8c"
_IMAGE_BASE = 0x140000000
_TEXT_RVA = 0x1000
_TEXT_SIZE = 0x200
_IAT_RVA = 0x2038
_IMPORT_STUB = 0x50000000
_STACK_BASE = 0x60000000
_RETURN_ADDRESS = 0x70000000


def _emulate(text: bytes, x0: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, 0x4000, UC_PROT_ALL)
    emulator.mem_write(_IMAGE_BASE + _TEXT_RVA, text)
    emulator.mem_write(_IMAGE_BASE + _IAT_RVA, _IMPORT_STUB.to_bytes(8, "little"))
    emulator.mem_map(_IMPORT_STUB, 0x1000, UC_PROT_ALL)
    # movz x0, #42; ret — a deterministic stand-in for the imported OS API.
    emulator.mem_write(_IMPORT_STUB, bytes.fromhex("400580d2c0035fd6"))
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, x0)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_IMAGE_BASE + _TEXT_RVA, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_pe_arm64_api_hashing_mutation_preserves_observable_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    if _FIXTURE_SHA256:
        expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass()._find_imports(binary)
        normalized_imports = [
            {
                **item,
                "address": pe_arm64_rva(int(item["address"])),
                "xref_addresses": [pe_arm64_rva(int(address)) for address in item["xref_addresses"]],
            }
            for item in imports
        ]
        expect(
            normalized_imports
            == [
                {
                    "name": "GetTickCount",
                    "address": _TEXT_RVA + 0x50,
                    "type": "FUNC",
                    "dll": "KERNEL32.dll",
                    "xref_addresses": [_TEXT_RVA + 0x50, _IAT_RVA],
                }
            ],
            imports,
        )
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size = int(text["vaddr"]), int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        cases = [(value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        before = [_emulate(original_text, value, flags) for value, flags in cases]

        mutation_pass = APIHashingPass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value, flags in cases]
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    cave_offset = int(text["paddr"]) + 0x100C - _TEXT_RVA
    call_offset = int(text["paddr"])
    expect(support.supports("PE", "arm64"), support)
    expect(
        result["imports_found"] == 1 and result["imports_hashed"] == 1 and result["imports_skipped"] == 0,
        result,
    )
    expect(
        len(records) == 1
        and pe_arm64_rva(int(records[0]["metadata"]["patched_call_sites"][0]["address"], 16)) == _TEXT_RVA,
        records,
    )
    expect(before == after, "API hashing PE AArch64 mutation changed architectural state")
    expect([state[0][0] for state in after[::16]] == [42, 42, 42, 42])
    expect(
        bool(changed)
        and changed <= (set(range(call_offset, call_offset + 4)) | set(range(cave_offset, cave_offset + 12))),
        changed,
    )
    expect(len(original_file) == len(after_file), "API hashing changed PE image layout")


@pytest.mark.integration
def test_pe_arm64_api_hashing_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    content = bytearray(_FIXTURE.read_bytes())
    # Replace the branch-over instruction at RVA 0x1008 with a NOP.
    content[0x408:0x40C] = bytes.fromhex("1f2003d5")
    target.write_bytes(content)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = APIHashingPass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, result)
    expect(mutation_pass.get_records() == [], mutation_pass.get_records())
    expect(target.read_bytes() == before, "unguarded PE ARM64 cave rejection changed bytes")
