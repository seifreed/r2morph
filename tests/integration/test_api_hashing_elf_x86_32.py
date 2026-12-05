"""Exercise API hashing through a real ELF32 import and PLT call."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path

import pytest
import unicorn
from unicorn import x86_const

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_IMAGE_BASE = 0x100000
_IMPORT_STUB = 0x200000
_STACK_BASE = 0x70000000
_PAGE_SIZE = 0x1000
_R_386_JMP_SLOT = 7
_LINUX_SYSCALL_INTERRUPT = 0x80
_EXIT_SYSCALL = 1


def _build_fixture(tmp_path: Path) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86-32 API hashing fixture")

    assembly = tmp_path / "api_hashing_elf32.S"
    assembly.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call puts@PLT\n"
        "    movl %eax, %ebx\n"
        "    movl $1, %eax\n"
        "    int $0x80\n"
        ".size _start, .-_start\n"
        ".globl _api_hash_cave\n"
        ".type _api_hash_cave,@function\n"
        "_api_hash_cave:\n"
        "    .rept 64\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size _api_hash_cave, .-_api_hash_cave\n",
        encoding="ascii",
    )
    binary = tmp_path / "api_hashing_elf32.so"
    compiler_args = ["-target", "i386-linux-gnu", "-fuse-ld=lld"] if Path(compiler).name == "clang" else ["-m32"]
    run_command(
        [
            compiler,
            *compiler_args,
            "-nostdlib",
            "-shared",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary,
            assembly,
        ],
        check=True,
        text=True,
    )
    return binary


def _run_with_plt_import(path: Path) -> tuple[int, tuple[str, ...]]:
    image = path.read_bytes()
    if image[:5] != b"\x7fELF\x01":
        raise AssertionError("fixture must be a 32-bit ELF image")

    phoff = struct.unpack_from("<I", image, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 42)
    segments = []
    for index in range(phnum):
        header = struct.unpack_from("<IIIIIIII", image, phoff + index * phentsize)
        p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, _, _ = header
        if p_type == 1:
            segments.append((p_offset, p_vaddr, p_filesz, p_memsz))

    mapped_start = min(vaddr & -_PAGE_SIZE for _, vaddr, _, _ in segments) + _IMAGE_BASE
    mapped_end = max((vaddr + memsz + _PAGE_SIZE - 1) & -_PAGE_SIZE for _, vaddr, _, memsz in segments)
    emu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    emu.mem_map(mapped_start, mapped_end - (mapped_start - _IMAGE_BASE))
    for offset, vaddr, file_size, _ in segments:
        emu.mem_write(_IMAGE_BASE + vaddr, image[offset : offset + file_size])
    emu.mem_map(_IMPORT_STUB, _PAGE_SIZE)
    emu.mem_write(_IMPORT_STUB, b"\xb8\x2a\x00\x00\x00\xc3")
    emu.mem_map(_STACK_BASE - _PAGE_SIZE, _PAGE_SIZE * 2)

    with Binary(path) as binary:
        relocations = binary.r2.cmdj("irj") or []
        import_relocation = next(
            (
                relocation
                for relocation in relocations
                if relocation.get("name") == "puts" and relocation.get("ntype") == _R_386_JMP_SLOT
            ),
            None,
        )
        if import_relocation is None:
            raise AssertionError(f"fixture has no ELF32 puts jump-slot relocation: {relocations!r}")
        plt_imports = binary.r2.cmdj("iij") or []
        puts = next((entry for entry in plt_imports if entry.get("name") == "puts"), None)
        if puts is None or not puts.get("plt"):
            raise AssertionError(f"radare2 did not discover the puts PLT import: {plt_imports!r}")
        import_address = _IMAGE_BASE + import_relocation["vaddr"]
        emu.mem_write(import_address, _IMPORT_STUB.to_bytes(4, "little"))
        emu.reg_write(x86_const.UC_X86_REG_EBX, import_address - 0x0C)

    import_calls: list[str] = []
    emu.hook_add(
        unicorn.UC_HOOK_CODE,
        lambda _emu, address, _size, _user_data: import_calls.append("puts") if address == _IMPORT_STUB else None,
    )
    exit_code: list[int] = []

    def handle_interrupt(machine: unicorn.Uc, interrupt: int, _user_data: object) -> None:
        if interrupt == _LINUX_SYSCALL_INTERRUPT and machine.reg_read(x86_const.UC_X86_REG_EAX) == _EXIT_SYSCALL:
            exit_code.append(machine.reg_read(x86_const.UC_X86_REG_EBX))
            machine.emu_stop()

    emu.hook_add(unicorn.UC_HOOK_INTR, handle_interrupt)
    entry = struct.unpack_from("<I", image, 24)[0] + _IMAGE_BASE
    emu.reg_write(x86_const.UC_X86_REG_ESP, _STACK_BASE)
    emu.emu_start(entry, mapped_end + _IMAGE_BASE, count=10_000)
    if not exit_code:
        raise AssertionError("ELF32 fixture did not exit through its import call")
    return exit_code[0], tuple(import_calls)


@pytest.mark.integration
def test_elf_x86_32_api_hashing_preserves_real_plt_import_observables(tmp_path: Path) -> None:
    if platform.system() == "Windows":
        pytest.skip("this ELF32 fixture requires a Unix ELF toolchain")
    if platform.system() != "Darwin" and platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("this ELF32 PLT proof currently targets the x86-64 Unicorn host")

    binary_path = _build_fixture(tmp_path)
    original = _run_with_plt_import(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = APIHashingPass(config={"api_list": ["puts"]}).apply(binary)

    mutated = _run_with_plt_import(binary_path)
    expect(result["imports_hashed"] == 1, f"ELF x86-32 real import was not hashed: {result!r}")
    expect(original == mutated == (42, ("puts",)), f"API hashing changed imported behavior: {original=}, {mutated=}")
