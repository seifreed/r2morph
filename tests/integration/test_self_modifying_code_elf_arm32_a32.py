"""Bounded ELF32 ARM A32 self-modifying-code evidence under Unicorn."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_SOURCE = _FIXTURES / "self_modifying_code_elf_arm32_a32.s"
_LINKER_SCRIPT = _FIXTURES / "self_modifying_code_elf_arm32_a32.ld"
_TARGET = 0x11000
_ENTRY = 0x10054
_STACK = 0x30000
_STACK_SIZE = 0x4000
_RETURN = 0x40000
_PAGE_SIZE = 0x1000
_ELF32_HEADER_SIZE = 52
_ELF32_PROGRAM_HEADER_SIZE = 32
_PT_LOAD = 1
_PF_RX = 5
_ARM_SVC_INTERRUPT = 2
_LINUX_ARM_MPROTECT = 125
_LINUX_ARM_CACHEFLUSH = 0xF0002
_EXPECTED_RETURN = 42
_TARGET_SIZE = 20
_RUNTIME_CONFIG = {
    "max_functions": 1,
    "probability": 1.0,
    "seed": 31,
    "single_threaded_initialization": True,
}
_ELF_EABI_FLAGS_OFFSET = 36
_ELF_PF_X = 1
_REGISTERS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
)


def _build_fixture(tmp_path: Path) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF ARM32 A32 self-modifying-code evidence requires clang, ld.lld, and radare2")
    obj = tmp_path / "selfmod_arm32.o"
    output = tmp_path / "selfmod_arm32"
    run_command([clang, "--target=armv7-linux-gnueabihf", "-marm", "-c", _SOURCE, "-o", obj], check=True, text=True)
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "-z",
            "max-page-size=4096",
            "-static",
            "-T",
            _LINKER_SCRIPT,
            obj,
            "-o",
            output,
        ],
        check=True,
        text=True,
    )
    return output


def _load_elf32(image: bytes, emulator: Any) -> None:
    if len(image) < _ELF32_HEADER_SIZE or image[:7] != b"\x7fELF\x01\x01\x01":
        raise AssertionError("fixture is not a little-endian ELF32 image")
    phoff = struct.unpack_from("<I", image, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 42)
    if phentsize != _ELF32_PROGRAM_HEADER_SIZE or phnum != 1:
        raise AssertionError(f"fixture program-header contract changed: {phentsize=}, {phnum=}")
    kind, offset, vaddr, _paddr, file_size, mem_size, flags, alignment = struct.unpack_from("<IIIIIIII", image, phoff)
    if kind != _PT_LOAD or flags != _PF_RX or offset != 0 or alignment != _PAGE_SIZE or file_size > mem_size:
        raise AssertionError("fixture must be one file-backed RX PT_LOAD segment")
    map_start = vaddr & ~(_PAGE_SIZE - 1)
    map_size = (mem_size + vaddr - map_start + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
    emulator.mem_map(map_start, map_size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    emulator.mem_write(vaddr, image[offset : offset + file_size])


def _target_function(binary: Binary) -> dict[str, Any]:
    function = next((item for item in binary.get_functions() if item.get("name") == "sym.smc_target"), None)
    if function is None:
        raise AssertionError(f"SMC target symbol was not analyzed: {binary.get_functions()!r}")
    return function


def _emulate(image: bytes, *, nzcv: int, start: int = _TARGET) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    _load_elf32(image, emulator)
    emulator.mem_map(_STACK, _STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    emulator.mem_map(_RETURN, _PAGE_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    stack_pointer = _STACK + _STACK_SIZE - 8
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, value in zip(_REGISTERS, range(0x11000001, 0x1100000E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_R0, 0xA5A5A5A5)
    emulator.reg_write(UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN)
    initial = {
        "registers": tuple(int(emulator.reg_read(register)) for register in _REGISTERS[1:]),
        "sp": int(emulator.reg_read(UC_ARM_REG_SP)),
        "cpsr": int(emulator.reg_read(UC_ARM_REG_CPSR)),
    }
    protections: list[tuple[int, int, int]] = []
    cache_flushes: list[tuple[int, int, int]] = []
    failures: list[str] = []

    def syscall(uc: Any, interrupt: int, _data: Any) -> None:
        if interrupt != _ARM_SVC_INTERRUPT:
            failures.append(f"unexpected ARM exception {interrupt}")
            return
        number = int(uc.reg_read(UC_ARM_REG_R7))
        first = int(uc.reg_read(UC_ARM_REG_R0))
        second = int(uc.reg_read(UC_ARM_REG_R1))
        third = int(uc.reg_read(UC_ARM_REG_R2))
        if number == _LINUX_ARM_MPROTECT:  # Linux ARM mprotect
            protections.append((first, second, third))
            try:
                uc.mem_protect(first, second, third)
            except unicorn.unicorn_py3.unicorn.UcError as error:
                failures.append(f"invalid mprotect request: {error}")
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFEA)  # -EINVAL
            else:
                uc.reg_write(UC_ARM_REG_R0, 0)
        elif number == _LINUX_ARM_CACHEFLUSH:  # Linux ARM cacheflush
            cache_flushes.append((first, second, third))
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            failures.append(f"unexpected syscall {number}")
            uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFDA)  # -ENOSYS

    emulator.hook_add(unicorn.UC_HOOK_INTR, syscall)
    try:
        emulator.emu_start(start, _RETURN, count=10000)
    except unicorn.unicorn_py3.unicorn.UcError as error:
        pc = int(emulator.reg_read(UC_ARM_REG_PC))
        opcode = bytes(emulator.mem_read(pc, 4)).hex()
        raise AssertionError(
            f"ARM emulation failed at 0x{pc:x} ({opcode}); protections={protections!r}; failures={failures!r}"
        ) from error
    result = {
        "r0": int(emulator.reg_read(UC_ARM_REG_R0)),
        "registers": tuple(int(emulator.reg_read(register)) for register in _REGISTERS[1:]),
        "sp": int(emulator.reg_read(UC_ARM_REG_SP)),
        "cpsr": int(emulator.reg_read(UC_ARM_REG_CPSR)),
        "pc": int(emulator.reg_read(UC_ARM_REG_PC)),
        "initial": initial,
        "protections": protections,
        "cache_flushes": cache_flushes,
        "failures": failures,
    }
    return result


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_decrypts_with_wx_and_preserves_state(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    before = {nzcv: _emulate(original, nzcv=nzcv) for nzcv in range(16)}
    expect(all(result["r0"] == _EXPECTED_RETURN and result["pc"] == _RETURN for result in before.values()))

    mutation = SelfModifyingCodePass(_RUNTIME_CONFIG)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        function = _target_function(binary)
        expect(function.get("size") == _TARGET_SIZE, f"unexpected target analysis: {function!r}")
        target_address = int(function["addr"])
        expect(mutation._can_encrypt_elf_arm32_function(binary, target_address, _TARGET_SIZE))
        result = mutation.apply(binary)
        binary.save()
    expect(result["functions_encrypted"] == 1, f"A32 ELF target was not encrypted: {result!r}")
    changed = path.read_bytes()
    expect(changed != original, "the self-modifying-code preview made no file changes")

    after = {nzcv: _emulate(changed, nzcv=nzcv) for nzcv in range(16)}
    for flags, result in after.items():
        expect(result["failures"] == [], f"syscall/emulation failure for NZCV={flags:x}: {result!r}")
        expect(
            result["r0"] == _EXPECTED_RETURN and result["pc"] == _RETURN,
            f"return behavior changed: {result!r}",
        )
        expect(result["registers"][:3] == before[flags]["registers"][:3], f"target outputs changed: {result!r}")
        expect(result["registers"][3:] == result["initial"]["registers"][3:], f"preserved GPRs changed: {result!r}")
        expect(result["sp"] == result["initial"]["sp"], f"SP changed: {result!r}")
        expect(result["cpsr"] == result["initial"]["cpsr"], f"CPSR changed: {result!r}")
        expect(
            result["protections"] == [(_TARGET, _PAGE_SIZE, 3), (_TARGET, _PAGE_SIZE, 5)],
            f"runtime must request RW then RX only: {result['protections']!r}",
        )
        expect(result["cache_flushes"] == [(_TARGET, _TARGET + _TARGET_SIZE, 0)], f"bad cache flush: {result!r}")


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    monkeypatch.setattr("r2morph.mutations.self_modifying_code.random.random", lambda: 0.0)
    mutation = SelfModifyingCodePass({**_RUNTIME_CONFIG, "probability": 0.0})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        binary.save()
    expect(result["functions_encrypted"] == 0, f"zero probability transformed a function: {result!r}")
    expect(not mutation.get_records(), "zero probability emitted a mutation record")
    expect(path.read_bytes() == original, "zero probability changed the complete ELF image")


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_rolls_back_partial_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation = SelfModifyingCodePass(_RUNTIME_CONFIG)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        target_address = int(_target_function(binary)["addr"])
        write_bytes = binary.write_bytes
        fail_once = True

        def partial_failure(address: int, data: bytes) -> bool:
            nonlocal fail_once
            if address == target_address + 4 and fail_once:
                fail_once = False
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_failure)
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0, f"failed install reported success: {result!r}")
        expect(not mutation.get_records(), "failed install emitted a mutation record")
    expect(not fail_once, "injected partial-write failure was not reached")
    expect(path.read_bytes() == original, "failed install did not restore the complete original file")


@pytest.mark.integration
@pytest.mark.parametrize("image_type", (1, 3))
def test_elf_arm32_a32_self_modifying_code_rejects_non_static_images(tmp_path: Path, image_type: int) -> None:
    path = _build_fixture(tmp_path)
    original = bytearray(path.read_bytes())
    struct.pack_into("<H", original, 16, image_type)
    path.write_bytes(original)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = SelfModifyingCodePass(_RUNTIME_CONFIG)
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0, f"unsafe ELF type {image_type} was transformed: {result!r}")
    expect(path.read_bytes() == bytes(original), "rejected ELF image was modified")


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_requires_single_threaded_initialization(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass({"max_functions": 1, "probability": 1.0}).apply(binary)
    expect(result["functions_encrypted"] == 0 and result["skipped"] is True, result)
    expect(path.read_bytes() == original, "missing runtime-safety opt-in modified ELF ARM32")


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_rejects_non_eabi_v5_images(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    image = bytearray(path.read_bytes())
    struct.pack_into("<I", image, _ELF_EABI_FLAGS_OFFSET, 0)
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass(_RUNTIME_CONFIG).apply(binary)
    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == bytes(image), "unsupported ARM EABI image was modified")


@pytest.mark.integration
def test_elf_arm32_a32_self_modifying_code_rejects_execute_only_pages(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    image = bytearray(path.read_bytes())
    phoff = struct.unpack_from("<I", image, 28)[0]
    struct.pack_into("<I", image, phoff + 24, _ELF_PF_X)
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass(_RUNTIME_CONFIG).apply(binary)
    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == bytes(image), "execute-only ELF ARM32 page was modified")
