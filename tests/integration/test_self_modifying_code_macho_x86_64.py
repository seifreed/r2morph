"""Bounded runtime and rejection evidence for fixed Mach-O x86-64 SMC."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_macho_x86_64"
_FIXTURE_SHA256 = "0c76457d16f9898ea638318968e251948696379339f0284d9e8ab136f58e9ecf"
_RUNTIME_BASE = 0x100000000
_IMAGE_MAP_SIZE = 0x4000
_STACK_BASE = 0x20000000
_SENTINEL = 0x30000000
_PAGE_SIZE = 0x1000
_EXPECTED_RESULT = 42
_CALLER_SAVED = (
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
)
_OTHER_REGISTERS = (UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)
_XMM_REGISTERS = tuple(getattr(unicorn.x86_const, f"UC_X86_REG_XMM{index}") for index in range(16))


def _image_offset(address: int, runtime_base: int) -> int:
    """Normalize radare2's relative or preferred-VA address into the mapped image."""
    return address - runtime_base if address >= runtime_base else address


def _execute_target(  # noqa: PLR0913
    *,
    runtime_base: int,
    function_address: int,
    original_target: bytes,
    target_bytes: bytes,
    cave_address: int | None = None,
    stub_bytes: bytes = b"",
    mprotect_stub: int,
) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_64,
    )
    emulator.mem_map(runtime_base, _IMAGE_MAP_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_SENTINEL, _PAGE_SIZE, unicorn.UC_PROT_ALL)
    target_runtime_address = runtime_base + function_address
    emulator.mem_write(target_runtime_address, target_bytes)
    if cave_address is not None:
        emulator.mem_write(runtime_base + cave_address, stub_bytes)
    # Model the dyld-resolved import as a function returning success. The hook
    # observes the actual ABI arguments before Unicorn executes the thunk's ret.
    emulator.mem_write(mprotect_stub, b"\xc3")
    mprotect_calls: list[tuple[int, int, int]] = []

    def mprotect_hook(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address == mprotect_stub:
            mprotect_calls.append(
                (
                    int(uc.reg_read(UC_X86_REG_RDI)),
                    int(uc.reg_read(UC_X86_REG_RSI)),
                    int(uc.reg_read(UC_X86_REG_RDX)),
                )
            )
            uc.reg_write(UC_X86_REG_RAX, 0)
            for register in _XMM_REGISTERS:
                uc.reg_write(register, 0)

    emulator.hook_add(unicorn.UC_HOOK_CODE, mprotect_hook)
    stack_pointer = _STACK_BASE + 0xFF8
    emulator.mem_write(stack_pointer, struct.pack("<Q", _SENTINEL))
    emulator.reg_write(UC_X86_REG_RSP, stack_pointer)
    for index, register in enumerate(_CALLER_SAVED + _OTHER_REGISTERS):
        emulator.reg_write(register, 0x1100000000000000 + index * 0x101)
    for index, register in enumerate(_XMM_REGISTERS):
        emulator.reg_write(register, int.from_bytes(bytes((index + 1,)) * 16, "little"))
    emulator.reg_write(UC_X86_REG_RAX, 0x12345678)
    initial_registers = {
        register: int(emulator.reg_read(register)) for register in _CALLER_SAVED + _OTHER_REGISTERS + _XMM_REGISTERS
    }
    emulator.emu_start(target_runtime_address, _SENTINEL, count=5000)
    return {
        "rax": int(emulator.reg_read(UC_X86_REG_RAX)),
        "rsp": int(emulator.reg_read(UC_X86_REG_RSP)),
        "rip": int(emulator.reg_read(UC_X86_REG_RIP)),
        "registers": {register: int(emulator.reg_read(register)) for register in initial_registers},
        "initial_registers": initial_registers,
        "target_bytes": bytes(emulator.mem_read(target_runtime_address, len(original_target))),
        "mprotect_calls": mprotect_calls,
        "initial_rsp": stack_pointer,
    }


def test_macho_x86_64_decrypt_stub_normalizes_radare2_address_domains() -> None:
    mutation = SelfModifyingCodePass()
    arguments = {
        "func_size": 32,
        "key_byte": 0x5A,
        "saved_prologue": b"\x90" * 5,
        "runtime_base": _RUNTIME_BASE,
        "mprotect_stub_addr": _RUNTIME_BASE + 0x2000,
    }
    rva_stub = mutation._build_xor_decrypt_stub_macho_x64(
        cave_addr=0x1700,
        func_addr=0x1200,
        analysis_base=0,
        **arguments,
    )
    preferred_va_stub = mutation._build_xor_decrypt_stub_macho_x64(
        cave_addr=_RUNTIME_BASE + 0x1700,
        func_addr=_RUNTIME_BASE + 0x1200,
        analysis_base=_RUNTIME_BASE,
        **arguments,
    )

    expect(rva_stub is not None and preferred_va_stub == rva_stub, "radare2 address bias changed the stub")


@pytest.mark.integration
def test_macho_x86_64_fixed_image_self_modification_preserves_execution_and_rejects_unsafe_images(
    tmp_path: Path,
) -> None:
    pytest.importorskip("unicorn")
    pristine = tmp_path / _FIXTURE.name
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256, "Mach-O fixture changed")
    shutil.copyfile(_FIXTURE, pristine)

    with Binary(pristine, writable=True) as binary:
        binary.analyze("aaa")
        runtime_info = SelfModifyingCodePass._macho_x64_runtime_info(binary)
        if runtime_info is None:
            raise AssertionError("Fixture has no verified fixed-image mprotect stub")
        target = next(item for item in binary.get_functions() if item.get("name") == "sym._encrypted_target")
        original_target = binary.read_bytes(target["addr"], target["size"])
        target_offset = _image_offset(target["addr"], runtime_info[0])
        original = _execute_target(
            runtime_base=runtime_info[0],
            function_address=target_offset,
            original_target=original_target,
            target_bytes=original_target,
            mprotect_stub=runtime_info[1],
        )
        mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        record = mutation_pass.get_records()[0] if mutation_pass.get_records() else None
        if record is None:
            raise AssertionError(f"Mach-O target was not encrypted: {result!r}")
        expect(result["functions_encrypted"] == 1, f"Mach-O target was not encrypted: {result!r}")
        expect(record.function_address == target["addr"], "Unexpected Mach-O function was encrypted")
        mutated_target = binary.read_bytes(target["addr"], target["size"])
        stub = binary.read_bytes(record.metadata["cave_address"], record.metadata["stub_size"])
        cave_offset = _image_offset(record.metadata["cave_address"], runtime_info[0])
        mutated = _execute_target(
            runtime_base=runtime_info[0],
            function_address=target_offset,
            original_target=original_target,
            target_bytes=mutated_target,
            cave_address=cave_offset,
            stub_bytes=stub,
            mprotect_stub=runtime_info[1],
        )

    expect(original["rax"] == mutated["rax"] == _EXPECTED_RESULT, "Mach-O mutation changed target result")
    expect(original["rsp"] == mutated["rsp"] == original["initial_rsp"] + 8, "Mach-O mutation changed stack state")
    expect(mutated["rip"] == original["rip"] == _SENTINEL, "Mach-O mutation returned to an unexpected address")
    expect(original["registers"] == mutated["registers"], "Mach-O mutation changed preserved registers")
    expect(original["target_bytes"] == mutated["target_bytes"] == original_target, "Target bytes were not decrypted")
    expect(original["mprotect_calls"] == [], "Unmodified target unexpectedly called mprotect")
    page_address = (_RUNTIME_BASE + target_offset) & ~(_PAGE_SIZE - 1)
    expect(
        mutated["mprotect_calls"] == [(page_address, _PAGE_SIZE, 7), (page_address, _PAGE_SIZE, 5)],
        "mprotect must make the page writable for decryption and restore RX afterward",
    )


@pytest.mark.parametrize("rejection", ("pie", "missing_mprotect"))
def test_macho_x86_64_rejects_unproven_runtime_images_without_writes(tmp_path: Path, rejection: str) -> None:
    target_path = tmp_path / f"{_FIXTURE.name}_{rejection}"
    image = bytearray(_FIXTURE.read_bytes())
    if rejection == "pie":
        flags = struct.unpack_from("<I", image, 24)[0]
        struct.pack_into("<I", image, 24, flags | 0x200000)  # MH_PIE
    else:
        name_count = image.count(b"mprotect")
        expect(name_count > 0, "Fixture has no mprotect import name to invalidate")
        image = bytearray(image.replace(b"mprotect", b"xprotect"))
    target_path.write_bytes(image)
    before = target_path.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(target_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(result["functions_encrypted"] == 0, f"Unsafe Mach-O image was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "Rejected Mach-O image produced a mutation record")
    expect(target_path.read_bytes() == before, "Rejected Mach-O image changed on disk")
