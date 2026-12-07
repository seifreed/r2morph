"""Emulated evidence for API hashing through a Mach-O i386 import stub."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import x86_const

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_macho_i386"
_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "api_hashing_macho_i386.s"
_FIXTURE_SHA256 = "9e24c02565a2a412455c5e85da7dd417229f94d1a0edb76051e4bddc0e7f6a58"
_SOURCE_SHA256 = "696691d805d523564047cee0ec3047adc6dd75e6bd0ebfd286f0ba916c78cf37"
_IMAGE_BASE = 0x1000
_IMPORT_TARGET = 0x3000
_STACK_BASE = 0x400000
_STACK_SIZE = 0x1000
_STOP_ADDRESS = 0x5000
_RETURN_VALUE = 42


def _run(
    image: bytes, *, text: dict[str, Any], import_stub: dict[str, Any], pointer: dict[str, Any]
) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_IMAGE_BASE, 0x3000)
    text_address = _runtime_address(int(text["vaddr"]), text)
    text_bytes = image[int(text["paddr"]) : int(text["paddr"]) + int(text["size"])]
    emulator.mem_write(text_address, text_bytes)
    import_address = _runtime_address(int(import_stub["vaddr"]), text)
    import_bytes = image[int(import_stub["paddr"]) : int(import_stub["paddr"]) + int(import_stub["size"])]
    emulator.mem_write(import_address, import_bytes)
    pointer_address = _runtime_address(int(pointer["vaddr"]), text)
    pointer_bytes = image[int(pointer["paddr"]) : int(pointer["paddr"]) + int(pointer["size"])]
    emulator.mem_write(pointer_address, pointer_bytes)
    emulator.mem_write(_IMPORT_TARGET, b"\xb8" + _RETURN_VALUE.to_bytes(4, "little") + b"\xc3")
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_pointer = _STACK_BASE + 0x800
    stack_start = stack_pointer - 16
    stack_before = bytearray(range(80))
    stack_before[16:20] = _STOP_ADDRESS.to_bytes(4, "little")
    emulator.mem_write(stack_start, bytes(stack_before))
    initial_registers = {
        x86_const.UC_X86_REG_EAX: 0x11223344,
        x86_const.UC_X86_REG_EBX: 0x22334455,
        x86_const.UC_X86_REG_ECX: 0x33445566,
        x86_const.UC_X86_REG_EDX: 0x44556677,
        x86_const.UC_X86_REG_ESI: 0x55667788,
        x86_const.UC_X86_REG_EDI: 0x66778899,
        x86_const.UC_X86_REG_EBP: _STACK_BASE + 0x900,
        x86_const.UC_X86_REG_ESP: stack_pointer,
        x86_const.UC_X86_REG_EFLAGS: 0x202,
    }
    for register, value in initial_registers.items():
        emulator.reg_write(register, value)
    emulator.emu_start(text_address, _STOP_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(register) for register in initial_registers),
        emulator.reg_read(x86_const.UC_X86_REG_EIP),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _sections(binary: Binary) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    sections = binary.get_sections()
    text = next(section for section in sections if section["name"].endswith("__text"))
    import_stub = next(section for section in sections if section["name"].endswith("__stubs"))
    pointer = next(section for section in sections if section["name"].endswith("__la_symbol_ptr"))
    return text, import_stub, pointer


def _runtime_address(address: int, text: dict[str, Any]) -> int:
    return _IMAGE_BASE + int(text["paddr"]) + address - int(text["vaddr"])


@pytest.mark.integration
def test_macho_i386_api_hashing_preserves_import_observables(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    source = _SOURCE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256, "Mach-O i386 fixture digest changed")
    expect(hashlib.sha256(source).hexdigest() == _SOURCE_SHA256, "Mach-O assembly source digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text, import_stub, pointer = _sections(binary)
        architecture = binary.get_arch_info()
        imports = APIHashingPass({"api_list": ["puts"], "arch": "x86"})._find_imports(binary)
        binary.r2.cmd(f"af @ 0x{int(text['vaddr']):x}")
        original_state = _run(original_file, text=text, import_stub=import_stub, pointer=pointer)
        rebased_state = _run(
            original_file,
            text={**text, "vaddr": int(text["vaddr"]) + 0x100000000},
            import_stub={**import_stub, "vaddr": int(import_stub["vaddr"]) + 0x100000000},
            pointer={**pointer, "vaddr": int(pointer["vaddr"]) + 0x100000000},
        )
        expect(rebased_state == original_state, "emulation changed when radare2 reported preferred absolute VAs")
        mutation_pass = APIHashingPass({"api_list": ["puts"], "arch": "x86"})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text, updated_stub, updated_pointer = _sections(binary)
        binary.save()

    mutated_file = target.read_bytes()
    mutated_state = _run(mutated_file, text=updated_text, import_stub=updated_stub, pointer=updated_pointer)
    call_site = int(records[0]["metadata"]["patched_call_sites"][0]["address"], 16) if records else -1
    call_size = 5
    allowed_offsets = (
        set(
            range(
                int(text["paddr"]) + int(records[0]["start_address"]) - int(text["vaddr"]),
                int(text["paddr"]) + int(records[0]["end_address"]) - int(text["vaddr"]),
            )
        )
        if records
        else set()
    )
    allowed_offsets.update(
        range(
            int(text["paddr"]) + call_site - int(text["vaddr"]),
            int(text["paddr"]) + call_site - int(text["vaddr"]) + call_size,
        )
    )
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_file, mutated_file, strict=True))
        if before != after
    }
    support = mutation_pass.get_support()
    checks = {
        "pinned synthetic i386 Mach-O import metadata is recognized by radare2": (
            architecture["format"],
            architecture["arch"],
            architecture["bits"],
            architecture["machine"],
        )
        == ("MACH0", "x86", 32, "386")
        and len(imports) == 1
        and imports[0]["name"] == "puts"
        and imports[0]["address"] == int(import_stub["vaddr"])
        and hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "Mach-O x86 target cell and reported architecture are enabled": support.supports("Mach-O", "x86")
        and result["architecture"] == "x86",
        "one imported call is routed through a recorded hash trampoline": result["imports_hashed"] == 1
        and result["imports_skipped"] == 0
        and len(records) == 1
        and records[0]["metadata"]["patched_call_sites"]
        == [
            {
                "address": hex(int(text["vaddr"])),
                "original_bytes": original_file[int(text["paddr"]) : int(text["paddr"]) + 5].hex(),
                "patched_bytes": mutated_file[int(text["paddr"]) : int(text["paddr"]) + 5].hex(),
            }
        ],
        "Unicorn preserves the imported result, registers, flags, stack, and return": original_state == mutated_state
        and original_state[0][0] == _RETURN_VALUE
        and original_state[1] == _STOP_ADDRESS,
        "only the trampoline cave and imported call instruction changed": bool(changed_offsets)
        and changed_offsets <= allowed_offsets,
        "Mach-O load commands and file size remain unchanged": len(original_file) == len(mutated_file)
        and original_file[:28] == mutated_file[:28],
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_i386_api_hashing_rejects_non_call_import_reference_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text, import_stub, _pointer = _sections(binary)
        call_site = int(text["vaddr"])
        jump_target = int(import_stub["vaddr"])
        jump = b"\xe9" + (jump_target - (call_site + 5)).to_bytes(4, "little", signed=True)
        expect(binary.write_bytes(call_site, jump), "failed to seed a direct jump to the import stub")
        binary.save()
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts"], "arch": "x86"}).apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"non-call import reference was unexpectedly patched: {result!r}")
    expect(target.read_bytes() == before, "rejected non-call reference changed the Mach-O image")
