"""Bounded ELF64 AArch64 API hashing evidence under Unicorn."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationRollbackError
from tests.utils.assertions import expect
from tests.utils.process import run_command

_IMAGE_BASE = 0x100000
_STACK_BASE = 0x70000000
_PAGE_SIZE = 0x1000
_ELF64_HEADER_SIZE = 64
_ELF64_PROGRAM_HEADER_SIZE = 56
_ELF_MACHINE_AARCH64 = 183
_R_AARCH64_JUMP_SLOT = 1026
_LINUX_EXIT_SYSCALL = 93
_ARM64_SVC_INTERRUPT = 2
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B = 0x14000000
_ARM64_BL = 0x94000000
_API_HASH = APIHashingPass({"api_list": ["puts"]})._hash_api("puts")


class _PartialWriteThenFail:
    """Leave a torn write at one API-hash transaction site."""

    def __init__(
        self,
        binary: Binary,
        fail_write_number: int,
        *,
        partial_reports_success: bool = False,
        fail_restore: bool = False,
    ) -> None:
        self._binary = binary
        self._fail_write_number = fail_write_number
        self._partial_reports_success = partial_reports_success
        self._fail_restore = fail_restore
        self._write_count = 0
        self._failed_address: int | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        if self._write_count == self._fail_write_number:
            self._failed_address = address
            if data:
                self._binary.write_bytes(address, bytes((data[0] ^ 0xFF,)))
            return self._partial_reports_success
        if self._fail_restore and address == self._failed_address:
            return False
        return self._binary.write_bytes(address, data)


def _build_fixture(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF AArch64 API hashing fixture")
    source = tmp_path / "api_hashing_elf_aarch64.S"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov x0, #7\n"
        "    bl puts\n"
        "    mov x0, #42\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n"
        ".globl _api_hash_cave\n"
        ".type _api_hash_cave,%function\n"
        "_api_hash_cave:\n"
        "    b 1f\n"
        "    .rept 64\n"
        "    nop\n"
        "    .endr\n"
        "1:  ret\n"
        ".size _api_hash_cave, .-_api_hash_cave\n",
        encoding="ascii",
    )
    binary = tmp_path / "api_hashing_elf_aarch64.so"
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


def _run_with_plt_import(path: Path) -> tuple[int, tuple[int, ...], tuple[int, ...]]:
    emulator, entry, load_bias = _load_elf64_aarch64(path)
    with Binary(path) as binary:
        plt_import = next(
            (entry for entry in binary.r2.cmdj("iij") or [] if entry.get("name") == "puts"),
            None,
        )
        if plt_import is None or not isinstance(plt_import.get("plt"), int):
            raise AssertionError("radare2 did not discover the AArch64 puts PLT entry")
        plt_address = load_bias + plt_import["plt"]

    import_arguments: list[int] = []
    import_hash_markers: list[int] = []
    exit_codes: list[int] = []

    def handle_code(machine: Uc, address: int, _size: int, _user_data: Any) -> None:
        if address != plt_address:
            return
        import_arguments.append(int(machine.reg_read(arm64_const.UC_ARM64_REG_X0)))
        import_hash_markers.append(int(machine.reg_read(arm64_const.UC_ARM64_REG_X16)) & 0xFFFFFFFF)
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
        raise AssertionError("ELF AArch64 fixture did not exit through its import call")
    return exit_codes[0], tuple(import_arguments), tuple(import_hash_markers)


@pytest.mark.integration
def test_elf_aarch64_api_hashing_preserves_plt_observables_and_hash_marker(tmp_path: Path) -> None:
    if platform.system() == "Windows":
        pytest.skip("ELF AArch64 fixture requires a Unix ELF toolchain")
    path = _build_fixture(tmp_path)
    original = _run_with_plt_import(path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass({"api_list": ["puts"]})._find_imports(binary)
        relocation = next(
            (item for item in binary.r2.cmdj("irj") or [] if item.get("name") == "puts"),
            None,
        )
        result = APIHashingPass({"api_list": ["puts"]}).apply(binary)
        binary.save()
    mutated = _run_with_plt_import(path)
    expect(
        relocation is not None and relocation.get("ntype") == _R_AARCH64_JUMP_SLOT,
        f"fixture lacks the expected AArch64 JUMP_SLOT: {relocation!r}",
    )
    expect(len(imports) == 1 and imports[0]["name"] == "puts", f"unexpected filtered imports: {imports!r}")
    expect(result["imports_hashed"] == 1, f"ELF AArch64 import was not hashed: {result!r}")
    expect(
        original[:2] == mutated[:2] == (42, (7,)),
        f"API hashing changed imported behavior: {original!r} -> {mutated!r}",
    )
    expect(mutated[2] == (_API_HASH,), f"expected hash marker in w16 at PLT entry, got {mutated[2]!r}")


@pytest.mark.integration
def test_elf_aarch64_api_hashing_empty_api_list_is_full_image_noop(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = APIHashingPass({"api_list": []})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"empty API list hashed imports: {result!r}")
    expect(not mutation_pass.get_records(), "empty API list retained API-hashing records")
    expect(path.read_bytes() == original, "empty API list changed the full ELF AArch64 image")


@pytest.mark.parametrize("fail_write_number", (1, 2), ids=("stub", "call-site"))
@pytest.mark.integration
def test_elf_aarch64_api_hashing_partial_write_restores_full_image(tmp_path: Path, fail_write_number: int) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = APIHashingPass({"api_list": ["puts"]})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(_PartialWriteThenFail(binary, fail_write_number))
        binary.save()

    expect(result["imports_hashed"] == 0, f"partial API-hashing write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial API-hashing write retained mutation records")
    expect(path.read_bytes() == original, "partial API-hashing write did not restore the full image")


@pytest.mark.parametrize("fail_write_number", (1, 2), ids=("stub", "call-site"))
@pytest.mark.integration
def test_elf_aarch64_api_hashing_partial_write_claimed_success_is_detected_and_restored(
    tmp_path: Path, fail_write_number: int
) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = APIHashingPass({"api_list": ["puts"]})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(_PartialWriteThenFail(binary, fail_write_number, partial_reports_success=True))
        binary.save()

    expect(result["imports_hashed"] == 0, f"torn write reported as successful was committed: {result!r}")
    expect(not mutation_pass.get_records(), "unverified partial write retained mutation records")
    expect(path.read_bytes() == original, "readback-detected partial write did not restore the full image")


@pytest.mark.parametrize("fail_write_number", (1, 2), ids=("stub", "call-site"))
@pytest.mark.integration
def test_elf_aarch64_api_hashing_unverifiable_partial_rollback_raises_fatal_error(
    tmp_path: Path, fail_write_number: int
) -> None:
    path = _build_fixture(tmp_path)
    mutation_pass = APIHashingPass({"api_list": ["puts"]})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(MutationRollbackError, match="binary must not be saved"):
            mutation_pass.apply(_PartialWriteThenFail(binary, fail_write_number, fail_restore=True))

    expect(not mutation_pass.get_records(), "fatal rollback failure retained mutation records")


@pytest.mark.integration
def test_elf_aarch64_api_hashing_validator_exception_restores_full_image(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = APIHashingPass({"api_list": ["puts"]})

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise OSError("injected validation failure")

    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained API-hashing records")
    expect(path.read_bytes() == original, "validator exception did not restore the full image")


@pytest.mark.integration
def test_elf_aarch64_api_hashing_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    mutation_pass = APIHashingPass({"api_list": ["puts"]})
    validations: list[dict[str, Any]] = []
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False))
    )

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the ELF AArch64 API-hashing record")
    expect(result["imports_hashed"] == 0, f"validator-rejected API hashing was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained API-hashing records")
    expect(path.read_bytes() == original, "validator rejection did not restore the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_aarch64_api_hashing_rolls_back_unsupported_import_call(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        imports = APIHashingPass({"api_list": ["puts"]})._find_imports(binary)
        xrefs, _ = APIHashingPass._find_import_xrefs(binary, imports[0])
        expect(len(xrefs) == 1, f"expected one puts call site, got {xrefs!r}")
        call_site = xrefs[0]["from"]
        original_call = binary.read_bytes(call_site, 4)
        instruction = int.from_bytes(original_call, "little")
        expect(instruction & _ARM64_BRANCH_MASK == _ARM64_BL, f"expected BL, got {original_call.hex()}")
        binary.write_bytes(call_site, (_ARM64_B | (instruction & 0x03FFFFFF)).to_bytes(4, "little"))
        binary.save()

    unsupported_input = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts"]}).apply(binary)
        binary.save()
    expect(result["imports_hashed"] == 0, f"unsupported B call was patched: {result!r}")
    expect(path.read_bytes() == unsupported_input, "rejected ELF AArch64 mutation did not roll back its cave")


@pytest.mark.integration
def test_elf_aarch64_api_hashing_rejects_non_jump_slot_relocation(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path) as binary:
        relocation = next(
            (item for item in binary.r2.cmdj("irj") or [] if item.get("name") == "puts"),
            None,
        )
        rela_plt = next(
            (section for section in binary.r2.cmdj("iSj") or [] if section.get("name") == ".rela.plt"),
            None,
        )
    expect(relocation is not None, "fixture has no puts relocation")
    expect(rela_plt is not None, "fixture has no .rela.plt section")
    relocation_offset = rela_plt["paddr"]
    original = path.read_bytes()
    info = int.from_bytes(original[relocation_offset + 8 : relocation_offset + 16], "little")
    unsupported_info = (info & 0xFFFFFFFF00000000) | (_R_AARCH64_JUMP_SLOT - 1)
    path.write_bytes(
        original[: relocation_offset + 8] + unsupported_info.to_bytes(8, "little") + original[relocation_offset + 16 :]
    )
    unsupported_input = path.read_bytes()

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass({"api_list": ["puts"]}).apply(binary)
        binary.save()
    expect(result["imports_hashed"] == 0, f"non-JUMP_SLOT import was unexpectedly hashed: {result!r}")
    expect(path.read_bytes() == unsupported_input, "unsupported relocation changed the input ELF")
