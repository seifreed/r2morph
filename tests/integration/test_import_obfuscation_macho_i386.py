"""Bounded emulation evidence for Mach-O i386 import obfuscation.

The fixture has LC_DYSYMTAB metadata recognized by radare2, but is synthetic.
Unicorn models the resolved lazy pointer through a test hook; this does not
exercise dyld or native Mach-O execution.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import x86_const

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_macho_i386"
_IMAGE_BASE = 0x1000
_IMPORT_TARGET = 0x3000
_PUTS_STUB_ADDRESS = 0x440
_X86_RELATIVE_JUMP_OPCODE = 0xE9
_REL32_SIZE_BYTES = 5
_STACK_BASE = 0x400000
_STOP_ADDRESS = 0x5000
_IMPORT_RESULT = 42


def _emulate_import_call(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, int, int, int]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_IMAGE_BASE, 0x3000, unicorn.UC_PROT_ALL)
    for section in sections:
        if section["name"].endswith(("__text", "__stubs", "__la_symbol_ptr")):
            start = int(section["paddr"])
            # The fixed fixture maps its segments at preferred_base + file offset.
            # Use that file mapping so R2's relative or absolute section VA form
            # does not change the bytes' emulated runtime address.
            address = _IMAGE_BASE + start
            emulator.mem_write(address, image[start : start + int(section["size"])])
    # Model dyld's resolved lazy pointer and imported function with an emulator
    # hook. The fixture itself does not contain a valid host dyld binding.
    emulator.mem_write(_IMAGE_BASE + 0x1000, _IMPORT_TARGET.to_bytes(4, "little"))
    stack_pointer = _STACK_BASE + 0x800
    emulator.mem_map(_STACK_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(stack_pointer, _STOP_ADDRESS.to_bytes(4, "little"))
    emulator.reg_write(x86_const.UC_X86_REG_ESP, stack_pointer)
    emulator.reg_write(x86_const.UC_X86_REG_EFLAGS, 0x202)
    hook_calls: list[int] = []

    def imported_function(uc: Any, address: int, _size: int, _data: Any) -> None:
        hook_calls.append(address)
        uc.reg_write(x86_const.UC_X86_REG_EAX, _IMPORT_RESULT)
        return_address = int.from_bytes(uc.mem_read(uc.reg_read(x86_const.UC_X86_REG_ESP), 4), "little")
        uc.reg_write(x86_const.UC_X86_REG_ESP, uc.reg_read(x86_const.UC_X86_REG_ESP) + 4)
        uc.reg_write(x86_const.UC_X86_REG_EIP, return_address)

    emulator.hook_add(unicorn.UC_HOOK_CODE, imported_function, begin=_IMPORT_TARGET, end=_IMPORT_TARGET)
    emulator.emu_start(_IMAGE_BASE + 0x400, _STOP_ADDRESS, count=64)
    return (
        emulator.reg_read(x86_const.UC_X86_REG_EAX),
        emulator.reg_read(x86_const.UC_X86_REG_ESP),
        emulator.reg_read(x86_const.UC_X86_REG_EIP),
        len(hook_calls),
    )


def test_synthetic_macho_i386_import_obfuscation_preserves_emulated_call_without_dyld(
    tmp_path: Path, request: Any
) -> None:
    request.node.user_properties.append(
        (
            "evidence_scope",
            "Synthetic Mach-O import metadata plus Unicorn resolution hook; "
            "no dyld or native execution is demonstrated.",
        )
    )
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        stub_section = next(section for section in sections if section["name"].endswith("__stubs"))
        expected_stub_address = int(stub_section["vaddr"]) + _PUTS_STUB_ADDRESS - int(stub_section["paddr"])
        imports = ImportTableObfuscationPass()._get_imports_macho(binary)
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imported = next(item for item in imports if item["name"] == "puts")
        xrefs = mutation_pass._find_call_xrefs(binary, imported["address"])
        caves = mutation_pass._find_x86_macho_caves(binary)
        expect(len(xrefs) == 1, f"expected one direct CALL to puts, got {xrefs!r}")
        expect(len(caves) == 1, f"expected one guarded executable NOP cave, got {caves!r}")
        call_site = int(xrefs[0]["from"])
        call_before = binary.read_bytes(call_site, 5)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    protected = target.read_bytes()
    record = next(record for record in records if record["metadata"].get("import_name") == "puts")
    stub_address = int(record["metadata"]["stub_address"])
    with Binary(target, writable=False) as binary:
        binary.analyze("aaa")
        patched_call = binary.read_bytes(call_site, 5)
        jump_stub = binary.read_bytes(stub_address, 5)
        reopened_sections = binary.get_sections()
        reopened_architecture = binary.get_arch_info()

    call_target = ImportTableObfuscationPass._x86_relative_branch_target(call_site, patched_call)
    stub_target = ImportTableObfuscationPass._x86_relative_branch_target(stub_address, jump_stub)
    text_section = next(section for section in sections if section["name"].endswith("__text"))
    allowed_offsets = set(
        range(
            int(text_section["paddr"]) + call_site - int(text_section["vaddr"]),
            int(text_section["paddr"]) + call_site - int(text_section["vaddr"]) + _REL32_SIZE_BYTES,
        )
    )
    allowed_offsets.update(
        range(
            int(text_section["paddr"]) + stub_address - int(text_section["vaddr"]),
            int(text_section["paddr"]) + stub_address - int(text_section["vaddr"]) + _REL32_SIZE_BYTES,
        )
    )
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, protected, strict=True)) if before != after
    }
    support = mutation_pass.get_support()
    checks = {
        "radare2 recognizes the synthetic i386 Mach-O puts import": (
            architecture["format"],
            architecture["arch"],
            architecture["bits"],
            architecture["machine"],
        )
        == ("MACH0", "x86", 32, "386")
        and len(imports) == 1
        and imported["address"] == expected_stub_address,
        "i386 Mach-O is declared as an experimental target": support.supports("Mach-O", "x86"),
        "one direct call is redirected through a recorded rel32 trampoline": result["imports_obfuscated"] == 1
        and result["call_sites_patched"] == 1
        and len(records) == 1
        and patched_call != call_before
        and call_target == stub_address
        and jump_stub[0] == _X86_RELATIVE_JUMP_OPCODE
        and stub_target == imported["address"],
        "only the 5-byte cave trampoline and 5-byte CALL were modified": bool(changed_offsets)
        and changed_offsets <= allowed_offsets,
        "Unicorn hook observes the same imported result, stack, and return": (
            _emulate_import_call(original, sections)
            == _emulate_import_call(protected, reopened_sections)
            == (_IMPORT_RESULT, _STACK_BASE + 0x804, _STOP_ADDRESS, 1)
        ),
        "Mach-O slice architecture and file layout remain unchanged": (
            reopened_architecture["arch"],
            reopened_architecture["bits"],
            reopened_architecture["machine"],
        )
        == ("x86", 32, "386")
        and len(original) == len(protected)
        and original[:28] == protected[:28],
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "record": record})


@pytest.mark.integration
def test_macho_i386_import_obfuscation_rejects_unguarded_cave_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        cave = ImportTableObfuscationPass()._find_x86_macho_caves(binary)[0]
        expect(binary.write_bytes(cave.address - 5, b"\x90" * 5), "failed to invalidate i386 cave guard")
        binary.save()
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"unguarded cave was unexpectedly used: {result!r}")
    expect(target.read_bytes() == before, "rejected Mach-O image was modified")
