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
_REL32_CALL_SIZE = 5
_CALL_REL32_OPCODE = 0xE8
_X86_NOP_OPCODE = 0x90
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


@pytest.mark.integration
def test_elf_x86_32_api_hashing_with_no_selected_apis_is_full_image_noop(tmp_path: Path) -> None:
    if platform.system() == "Windows":
        pytest.skip("this ELF32 fixture requires a Unix ELF toolchain")

    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": []})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"empty API list hashed an ELF32 import: {result!r}")
    expect(not mutation_pass.get_records(), "empty API list retained ELF32 API-hashing records")
    expect(binary_path.read_bytes() == original_image, "empty API list changed the ELF32 image")


@pytest.mark.integration
def test_elf_x86_32_api_hashing_rejects_non_call_reference_without_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() == "Windows":
        pytest.skip("this ELF32 fixture requires a Unix ELF toolchain")

    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = APIHashingPass(config={"api_list": ["puts"]})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        imports = binary.r2.cmdj("iij") or []
        puts = next((item for item in imports if item.get("name") == "puts"), None)
        expect(puts is not None, f"ELF32 fixture has no puts import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {puts['plt']}") or []
        expect(len(xrefs) == 1, f"ELF32 fixture should have one direct call site: {xrefs!r}")
        call_site = int(xrefs[0]["from"])
        read_bytes = binary.read_bytes

        def non_call_instruction(address: int, size: int) -> bytes:
            data = read_bytes(address, size)
            if address == call_site and size >= _REL32_CALL_SIZE and data:
                return bytes([_X86_NOP_OPCODE]) + data[1:]
            return data

        monkeypatch.setattr(binary, "read_bytes", non_call_instruction)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"invalid x86 reference was hashed: {result!r}")
    expect(not mutation_pass.get_records(), "invalid x86 reference retained API-hashing records")
    expect(binary_path.read_bytes() == original_image, "invalid x86 reference changed the ELF32 image")


@pytest.mark.integration
def test_elf_x86_32_api_hashing_rolls_back_partial_callsite_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() == "Windows":
        pytest.skip("this ELF32 fixture requires a Unix ELF toolchain")

    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    failed_writes: list[int] = []
    mutation_pass = APIHashingPass(config={"api_list": ["puts"]})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        imports = binary.r2.cmdj("iij") or []
        puts = next((item for item in imports if item.get("name") == "puts"), None)
        expect(puts is not None, f"ELF32 fixture has no puts import: {imports!r}")
        xrefs = binary.r2.cmdj(f"axtj @ {puts['plt']}") or []
        expect(len(xrefs) == 1, f"ELF32 fixture should have one direct call site: {xrefs!r}")
        call_site = int(xrefs[0]["from"])
        original_call = binary.read_bytes(call_site, _REL32_CALL_SIZE)
        expect(
            len(original_call) == _REL32_CALL_SIZE and original_call[0] == _CALL_REL32_OPCODE,
            "ELF32 call site is not a rel32 CALL",
        )
        write_bytes = binary.write_bytes

        def partial_callsite_write(address: int, data: bytes) -> bool:
            if address == call_site and data != original_call:
                failed_writes.append(address)
                expect(write_bytes(address, data[:2]), "could not inject the partial ELF32 call-site write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_callsite_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_writes == [call_site], f"partial call-site write was not injected: {failed_writes!r}")
    expect(result["imports_hashed"] == 0, f"partial call-site write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial call-site failure retained API-hashing records")
    expect(binary_path.read_bytes() == original_image, "partial call-site failure left stub or call bytes behind")
