"""Synthetic Unicorn evidence for the bounded Mach-O i386 SMC preview."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_EDI,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_macho_i386"
_FIXTURE_SHA256 = "0a287dbd4b06098a85e1cff07f61c74f532f6ed58d466aed9c19bae1f4d919ac"
_RUNTIME_BASE = 0x1000
_IMAGE_SIZE = 0x2000
_STACK_BASE = 0x3000
_STACK_SIZE = 0x1000
_SENTINEL = 0x5000
_PAGE_SIZE = 0x1000
_MPROTECT_STUB_OFFSET = 0x600
_TARGET_OFFSET = 0x420
_EXPECTED = 42
_PRESERVED_REGISTERS = (UC_X86_REG_EBX, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EFLAGS)


def _run(
    *,
    image: bytes,
    entry_offset: int,
    import_offset: int,
    initial_permissions: int,
    fail_call: int | None = None,
) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    emulator.mem_map(_RUNTIME_BASE, _IMAGE_SIZE, initial_permissions)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    emulator.mem_write(_RUNTIME_BASE, image[:_IMAGE_SIZE])
    stack_pointer = _STACK_BASE + _STACK_SIZE - 4
    emulator.mem_write(stack_pointer, struct.pack("<I", _SENTINEL))
    emulator.reg_write(UC_X86_REG_ESP, stack_pointer)
    for index, register in enumerate(_PRESERVED_REGISTERS):
        emulator.reg_write(register, 0x13572468 + index * 0x101)
    emulator.reg_write(UC_X86_REG_EFLAGS, 0x246)
    calls: list[tuple[int, int, int]] = []

    def imported_mprotect(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address != _RUNTIME_BASE + import_offset:
            return
        esp = int(uc.reg_read(UC_X86_REG_ESP))
        return_address = struct.unpack("<I", uc.mem_read(esp, 4))[0]
        target, length, protection = struct.unpack("<III", uc.mem_read(esp + 4, 12))
        calls.append((target, length, protection))
        if len(calls) != fail_call:
            uc.mem_protect(target, length, protection)
        uc.reg_write(UC_X86_REG_EAX, 0 if len(calls) != fail_call else 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_ESP, esp + 4)
        uc.reg_write(UC_X86_REG_EIP, return_address)

    emulator.hook_add(unicorn.UC_HOOK_CODE, imported_mprotect)
    emulator.emu_start(_RUNTIME_BASE + entry_offset, _SENTINEL, count=5000)
    return {
        "eax": int(emulator.reg_read(UC_X86_REG_EAX)),
        "esp": int(emulator.reg_read(UC_X86_REG_ESP)),
        "preserved": {register: int(emulator.reg_read(register)) for register in _PRESERVED_REGISTERS},
        "calls": calls,
        "target": bytes(emulator.mem_read(_RUNTIME_BASE + _TARGET_OFFSET, 16)),
    }


@pytest.mark.integration
def test_synthetic_macho_i386_preview_preserves_semantics_and_models_mprotect(tmp_path: Path) -> None:
    pytest.importorskip("unicorn")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256, "Mach-O fixture changed")
    target_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target_path)
    original_image = target_path.read_bytes()

    with Binary(target_path, writable=True) as binary:
        binary.analyze("aaa")
        info = SelfModifyingCodePass._macho_i386_runtime_info(binary)
        expect(info == (_RUNTIME_BASE, _MPROTECT_STUB_OFFSET), f"Unexpected imported stub resolution: {info!r}")
        analysis_base = int((binary.r2.cmdj("ij") or {}).get("bin", {}).get("baddr", 0))
        expect(analysis_base in {0, info[0]}, f"Unexpected radare2 Mach-O address base: {analysis_base:#x}")
        imported_stub = binary.r2.cmdj("iij")[0].get("plt")
        imported_stub_va = None
        if isinstance(imported_stub, int):
            imported_stub_va = imported_stub if imported_stub >= info[0] else info[0] + imported_stub
        expect(
            imported_stub_va == info[0] + _MPROTECT_STUB_OFFSET,
            f"Mach-O import metadata did not resolve mprotect stub: {imported_stub!r}",
        )
        target = next(item for item in binary.get_functions() if item["addr"] - analysis_base == _TARGET_OFFSET)
        original_target = binary.read_bytes(target["addr"], target["size"])
        baseline = _run(
            image=original_image,
            entry_offset=0x400,
            import_offset=info[1],
            initial_permissions=unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
        )
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation.apply(binary)
        record = next((item for item in mutation.get_records() if item.function_address == target["addr"]), None)
        expect(record is not None, f"The expected leaf was not transformed: {result!r}")
        mutated_image = target_path.read_bytes()

    runtime = _run(
        image=mutated_image,
        entry_offset=0x400,
        import_offset=info[1],
        initial_permissions=unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
    )
    expect(baseline["eax"] == runtime["eax"] == _EXPECTED, "Target return value changed")
    expect(baseline["esp"] == runtime["esp"], "Target stack state changed")
    expect(baseline["preserved"] == runtime["preserved"], "Target register/flags state changed")
    expect(baseline["target"] == original_target, "Baseline target bytes differ from fixture")
    expect(runtime["target"] == original_target, "Runtime decrypt did not restore original target bytes")
    page_address = (_RUNTIME_BASE + _TARGET_OFFSET) & ~(_PAGE_SIZE - 1)
    expect(
        runtime["calls"] == [(page_address, _PAGE_SIZE, 7), (page_address, _PAGE_SIZE, 5)],
        f"Unexpected modeled mprotect ABI/state sequence: {runtime['calls']!r}",
    )
    for failed_call in (1, 2):
        with pytest.raises(unicorn.UcError, match="Invalid instruction"):
            _run(
                image=mutated_image,
                entry_offset=0x400,
                import_offset=info[1],
                initial_permissions=unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
                fail_call=failed_call,
            )


@pytest.mark.parametrize("rejection", ("pie", "missing_import", "malformed_indirect_table", "non_rx_text"))
def test_synthetic_macho_i386_rejects_unproven_images_without_writes(tmp_path: Path, rejection: str) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    if rejection == "pie":
        flags = struct.unpack_from("<I", image, 24)[0]
        struct.pack_into("<I", image, 24, flags | 0x200000)
    elif rejection == "missing_import":
        image = bytearray(image.replace(b"_mprotect", b"_xprotect"))
    elif rejection == "non_rx_text":
        struct.pack_into("<I", image, 72, 7)  # __TEXT initprot is no longer RX.
    else:
        struct.pack_into("<I", image, 0x2014, 0xFFFFFFFF)
    target_path = tmp_path / f"{_FIXTURE.name}_{rejection}"
    target_path.write_bytes(image)
    before = target_path.read_bytes()

    with Binary(target_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation.apply(binary)

    expect(result["functions_encrypted"] == 0, f"Unsafe image was transformed: {result!r}")
    expect(not mutation.get_records(), "Rejected image produced a mutation record")
    expect(target_path.read_bytes() == before, "Rejected image changed on disk")
