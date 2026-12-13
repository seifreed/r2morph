"""Bounded ELF64 AArch64 import obfuscation behavior under Unicorn."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_IMAGE_BASE = 0x100000
_STACK_BASE = 0x70000000
_PAGE_SIZE = 0x1000
_ELF64_PROGRAM_HEADER_SIZE = 56
_ELF_MACHINE_AARCH64 = 183
_ELF_ET_EXEC = 2
_ELF_ET_DYN = 3
_R_AARCH64_JUMP_SLOT = 1026
_LINUX_EXIT_SYSCALL = 93
_ARM64_SVC_INTERRUPT = 2
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B = 0x14000000
_ARM64_BL = 0x94000000
_CALLS_TO_PUTS = 2
_FAIL_WRITE_NUMBER = 3


class _FailFirstWrite:
    """Inject a stub-install failure while retaining the real parser."""

    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._write_count = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        if self._write_count == 1:
            return False
        return self._binary.write_bytes(address, data)


class _FailThirdWrite:
    """Inject one backing-store failure while retaining the real parser."""

    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._write_count = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        if self._write_count == _FAIL_WRITE_NUMBER:
            return False
        return self._binary.write_bytes(address, data)


def _build_fixture(tmp_path: Path, *, executable: bool = True, owned_cave: bool = False) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF AArch64 import-obfuscation fixture")
    source = tmp_path / "import_obfuscation_elf_aarch64.S"
    cave = (
        ".globl _import_obfuscation_cave\n.type _import_obfuscation_cave,%function\n" "_import_obfuscation_cave:\n"
        if owned_cave
        else "1: b 2f\n"
    )
    cave += "    .rept 64\n    nop\n    .endr\n2:  ret\n"
    if owned_cave:
        cave += ".size _import_obfuscation_cave, .-_import_obfuscation_cave\n"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov x0, #7\n"
        "    bl puts\n"
        "    mov x0, #8\n"
        "    bl puts\n"
        "    mov x0, #42\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        "    b .\n"
        ".size _start, .-_start\n" + cave,
        encoding="ascii",
    )
    binary = tmp_path / "import_obfuscation_elf_aarch64"
    if not executable:
        run_command(
            [
                clang,
                "--target=aarch64-linux-gnu",
                "-fuse-ld=lld",
                "-nostdlib",
                "-shared",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                binary,
                source,
            ],
            check=True,
            text=True,
            timeout=30,
        )
        return binary
    import_stub = tmp_path / "import_stub.S"
    import_stub.write_text(
        ".text\n" ".globl puts\n" ".type puts,%function\n" "puts:\n" "    ret\n" ".size puts, .-puts\n",
        encoding="ascii",
    )
    stub_library = tmp_path / "libstub.so"
    run_command(
        [
            clang,
            "--target=aarch64-linux-gnu",
            "-fuse-ld=lld",
            "-nostdlib",
            "-shared",
            "-Wl,-soname,libstub.so",
            "-x",
            "assembler",
            "-o",
            stub_library,
            import_stub,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    run_command(
        [
            clang,
            "--target=aarch64-linux-gnu",
            "-fuse-ld=lld",
            "-nostdlib",
            "-no-pie",
            "-Wl,-e,_start",
            "-Wl,--dynamic-linker=/lib/ld-linux-aarch64.so.1",
            "-Wl,--image-base=0",
            f"-L{tmp_path}",
            "-lstub",
            "-x",
            "assembler",
            "-o",
            binary,
            source,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _load_elf64_aarch64(path: Path) -> tuple[Uc, int, int]:
    raw = path.read_bytes()
    if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 18)[0] != _ELF_MACHINE_AARCH64:
        raise AssertionError("fixture must be a little-endian ELF64 AArch64 image")
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 54)
    if phentsize != _ELF64_PROGRAM_HEADER_SIZE or phoff + phentsize * phnum > len(raw):
        raise AssertionError("fixture has out-of-bounds ELF program headers")
    load_segments: list[tuple[int, int, int, int]] = []
    for index in range(phnum):
        p_type, _p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + index * phentsize
        )
        if p_type == 1:
            if p_offset + p_filesz > len(raw) or p_filesz > p_memsz:
                raise AssertionError("fixture has an invalid PT_LOAD bound")
            load_segments.append((p_offset, p_vaddr, p_filesz, p_memsz))
    if not load_segments:
        raise AssertionError("fixture has no PT_LOAD segment")

    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped_pages: set[int] = set()
    for offset, vaddr, file_size, mem_size in load_segments:
        start = (vaddr + _IMAGE_BASE) & ~(_PAGE_SIZE - 1)
        end = (vaddr + _IMAGE_BASE + max(mem_size, file_size) + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
        for page in range(start, end, _PAGE_SIZE):
            if page not in mapped_pages:
                emulator.mem_map(page, _PAGE_SIZE)
                mapped_pages.add(page)
        emulator.mem_write(vaddr + _IMAGE_BASE, raw[offset : offset + file_size])
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE * 2)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + _PAGE_SIZE * 2 - 16)
    entry = struct.unpack_from("<Q", raw, 24)[0] + _IMAGE_BASE
    return emulator, entry, _IMAGE_BASE


def _run_fixture(path: Path) -> tuple[int, tuple[int, ...]]:
    emulator, entry, load_bias = _load_elf64_aarch64(path)
    with Binary(path) as binary:
        plt_import = next(
            (item for item in binary.r2.cmdj("iij") or [] if item.get("name") == "puts"),
            None,
        )
        if plt_import is None or not isinstance(plt_import.get("plt"), int):
            raise AssertionError("radare2 did not discover the AArch64 puts PLT entry")
        plt_address = load_bias + plt_import["plt"]

    arguments: list[int] = []
    exit_codes: list[int] = []

    def handle_code(machine: Uc, address: int, _size: int, _user_data: Any) -> None:
        if address == plt_address:
            arguments.append(int(machine.reg_read(arm64_const.UC_ARM64_REG_X0)))
            machine.reg_write(arm64_const.UC_ARM64_REG_X0, 9)
            machine.reg_write(arm64_const.UC_ARM64_REG_PC, machine.reg_read(arm64_const.UC_ARM64_REG_X30))

    def handle_interrupt(machine: Uc, interrupt: int, _user_data: Any) -> None:
        if interrupt == _ARM64_SVC_INTERRUPT and machine.reg_read(arm64_const.UC_ARM64_REG_X8) == _LINUX_EXIT_SYSCALL:
            exit_codes.append(int(machine.reg_read(arm64_const.UC_ARM64_REG_X0)))
            machine.emu_stop()

    emulator.hook_add(unicorn.UC_HOOK_CODE, handle_code)
    emulator.hook_add(unicorn.UC_HOOK_INTR, handle_interrupt)
    emulator.emu_start(entry, 0, count=10_000)
    if not exit_codes:
        raise AssertionError("ELF AArch64 fixture did not exit after its import call")
    return exit_codes[0], tuple(arguments)


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_preserves_plt_behavior(tmp_path: Path) -> None:
    if platform.system() == "Windows":
        pytest.skip("ELF AArch64 fixture requires a Unix ELF toolchain")
    path = _build_fixture(tmp_path)
    expect(struct.unpack_from("<H", path.read_bytes(), 16)[0] == _ELF_ET_EXEC, "fixture is not a real ET_EXEC image")
    original_behavior = _run_fixture(path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = binary.r2.cmdj("iij") or []
        relocations = binary.r2.cmdj("irj") or []
        caves = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1})._find_elf_aarch64_caves(binary)
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1}).apply(binary)
        binary.save()
    mutated_behavior = _run_fixture(path)
    puts = next((item for item in imports if item.get("name") == "puts"), None)
    relocation = next((item for item in relocations if item.get("name") == "puts"), None)
    expect(puts is not None, f"fixture has no puts import: {imports!r}")
    expect(
        relocation is not None and relocation.get("ntype") == _R_AARCH64_JUMP_SLOT,
        f"unexpected relocation: {relocation!r}",
    )
    expect(caves, "guarded, unreferenced executable NOP cave was not discovered")
    expect(result["imports_obfuscated"] == 1, f"ELF AArch64 import was not obfuscated: {result!r}")
    expect(result["call_sites_patched"] == _CALLS_TO_PUTS, f"expected two redirected BL calls: {result!r}")
    expect(
        original_behavior == mutated_behavior == (42, (7, 8)),
        f"import behavior changed: {original_behavior!r} -> {mutated_behavior!r}",
    )


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"probability=0 applied an import rewrite: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained import-obfuscation records")
    expect(path.read_bytes() == original, "probability=0 changed the ELF AArch64 image")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rejects_pie_without_changes(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path, executable=False)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0}).apply(binary)
        binary.save()
    expect(struct.unpack_from("<H", original, 16)[0] == _ELF_ET_DYN, "PIE fixture is not ET_DYN")
    expect(result.get("skipped") is True, f"PIE image was not rejected: {result!r}")
    expect(path.read_bytes() == original, "rejected PIE image changed")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rejects_symbol_owned_cave(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path, owned_cave=True)
    with Binary(path) as binary:
        binary.analyze("aaa")
        caves = ImportTableObfuscationPass()._find_elf_aarch64_caves(binary)
    expect(not caves, f"symbol-owned code was accepted as an import cave: {caves!r}")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rejects_entrypoint_cave(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        binary.analyze("aaa")
        caves = ImportTableObfuscationPass()._find_elf_aarch64_caves(binary)
    expect(caves, "fixture did not contain an unowned cave before entrypoint mutation")
    raw = bytearray(path.read_bytes())
    struct.pack_into("<Q", raw, 24, caves[0].address)
    path.write_bytes(raw)
    with Binary(path) as binary:
        binary.analyze("aaa")
        rejected_caves = ImportTableObfuscationPass()._find_elf_aarch64_caves(binary)
    expect(not rejected_caves, f"ELF entrypoint was accepted as an import cave: {rejected_caves!r}")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rejects_unsupported_relocation_without_changes(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        rela_plt = next(
            (section for section in binary.r2.cmdj("iSj") or [] if section.get("name") == ".rela.plt"),
            None,
        )
    expect(rela_plt is not None, "fixture has no .rela.plt section")
    original = bytearray(path.read_bytes())
    relocation_offset = rela_plt["paddr"]
    info = int.from_bytes(original[relocation_offset + 8 : relocation_offset + 16], "little")
    unsupported_info = (info & 0xFFFFFFFF00000000) | (_R_AARCH64_JUMP_SLOT - 1)
    original[relocation_offset + 8 : relocation_offset + 16] = unsupported_info.to_bytes(8, "little")
    path.write_bytes(original)
    rejected_input = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0}).apply(binary)
        binary.save()
    expect(result.get("imports_obfuscated", 0) == 0, f"unsupported relocation was mutated: {result!r}")
    expect(path.read_bytes() == rejected_input, "rejected relocation changed code or cave bytes")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rejection_leaves_calls_and_caves_unchanged(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imported = next(item for item in binary.r2.cmdj("iij") or [] if item.get("name") == "puts")
        xrefs = binary.r2.cmdj(f"axtj @ {imported['plt']}") or []
        expect(len(xrefs) == _CALLS_TO_PUTS, f"fixture must have two parser-discovered puts xrefs: {xrefs!r}")
        for xref in xrefs:
            call_site = xref["from"]
            original_call = binary.read_bytes(call_site, 4)
            word = int.from_bytes(original_call, "little")
            expect(word & _ARM64_BRANCH_MASK == _ARM64_BL, f"fixture call is not BL: {original_call.hex()}")
            binary.write_bytes(call_site, (_ARM64_B | (word & 0x03FFFFFF)).to_bytes(4, "little"))
        binary.save()
    unsupported_input = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = ImportTableObfuscationPass({"probability": 1.0}).apply(binary)
        binary.save()
    expect(result["imports_obfuscated"] == 0, f"non-link branch was unexpectedly redirected: {result!r}")
    expect(path.read_bytes() == unsupported_input, "rejected call changed the executable or cave")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_rolls_back_partial_write_failure(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        result = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1}).apply(_FailThirdWrite(binary))
        binary.save()
    expect(result["imports_obfuscated"] == 0, f"partial call-site write unexpectedly succeeded: {result!r}")
    expect(path.read_bytes() == original, "failed call-site patch did not restore the stub and previous call site")


@pytest.mark.integration
def test_elf_aarch64_import_obfuscation_restores_failed_stub_write(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(_FailFirstWrite(binary))
        binary.save()

    expect(result["imports_obfuscated"] == 0, f"failed stub write unexpectedly succeeded: {result!r}")
    expect(not mutation_pass.get_records(), "failed stub write retained import-obfuscation records")
    expect(path.read_bytes() == original, "failed stub write changed the ELF AArch64 image")
