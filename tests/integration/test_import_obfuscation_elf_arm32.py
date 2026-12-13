"""Bounded ELF32 ARM/A32 import obfuscation behavior under Unicorn."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "import_obfuscation_elf_arm32.s"
_PAGE_SIZE = 0x1000
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF_ARM_MACHINE = 40
_ELF_PT_LOAD = 1
_ELF_PF_RW = 6
_EXPECTED_RW_LOADS = 2
_EXPECTED_IMPORT_CALLS = 2
_EXPECTED_IMPORT_ARGUMENTS = (7, 8)
_FAIL_WRITE_NUMBER = 3
_STACK_BASE = 0x300000
_RETURN_ADDRESS = 0x700000


class _FailThirdWrite:
    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._writes = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._writes += 1
        if self._writes == _FAIL_WRITE_NUMBER:
            self._binary.write_bytes(address, data[:2])
            return False
        return self._binary.write_bytes(address, data)


class _FailFirstWrite:
    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._failed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        if not self._failed:
            self._failed = True
            self._binary.write_bytes(address, data[:2])
            return False
        return self._binary.write_bytes(address, data)


def _build_fixture(tmp_path: Path, *, pie: bool = False, cave_case: str = "", call_case: str = "") -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF ARM32 import-obfuscation fixture")
    library_source = tmp_path / "import_stub.s"
    library_source.write_text(
        ".syntax unified\n.arm\n.text\n.globl puts\n.type puts,%function\nputs:\n    bx lr\n" ".size puts, .-puts\n",
        encoding="ascii",
    )
    library = tmp_path / "libimport_stub.so"
    run_command(
        [
            clang,
            "--target=arm-linux-gnueabi",
            "-marm",
            "-fuse-ld=lld",
            "-nostdlib",
            "-shared",
            "-Wl,-soname,libimport_stub.so",
            "-o",
            library,
            library_source,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    source = tmp_path / "import_obfuscation_elf_arm32.s"
    source_text = _SOURCE.read_text(encoding="ascii")
    if cave_case == "symbol":
        source_text = source_text.replace(
            ".Limport_obfuscation_cave:",
            ".globl declared_cave\n.type declared_cave,%function\ndeclared_cave:",
        ).replace(".Limport_obfuscation_cave_end:", ".Limport_obfuscation_cave_end:")
        source_text += "\n.size declared_cave, .-declared_cave\n"
    elif cave_case == "xref":
        source_text = source_text.replace(
            "    bl imported_target\n",
            "    bl imported_target\n    bl .Limport_obfuscation_cave+4\n",
        )
    if call_case == "conditional":
        source_text = source_text.replace("    bl puts\n", "    blne puts\n")
    source.write_text(source_text, encoding="ascii")
    binary = tmp_path / "import_obfuscation_elf_arm32"
    run_command(
        [
            clang,
            "--target=arm-linux-gnueabi",
            "-marm",
            "-fuse-ld=lld",
            "-nostdlib",
            "-Wl,-e,_start",
            "-Wl,--image-base=0",
            "-Wl,--dynamic-linker=/lib/ld-linux-armhf.so.3",
            "-Wl,-z,max-page-size=4096",
            "-Wl,--build-id=none",
            "-pie" if pie else "-no-pie",
            f"-L{tmp_path}",
            "-limport_stub",
            "-o",
            binary,
            source,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _load_elf32(path: Path) -> tuple[Any, list[tuple[int, int, int, int]]]:
    raw = path.read_bytes()
    if raw[:6] != b"\x7fELF\x01\x01" or struct.unpack_from("<H", raw, 18)[0] != _ELF_ARM_MACHINE:
        raise AssertionError("fixture must be a little-endian ELF32 ARM image")
    phoff = struct.unpack_from("<I", raw, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 42)
    if phentsize != _ELF32_PROGRAM_HEADER_SIZE or phoff + phentsize * phnum > len(raw):
        raise AssertionError("fixture has out-of-bounds ELF program headers")
    loads: list[tuple[int, int, int, int]] = []
    for index in range(phnum):
        p_type, offset, vaddr, _, file_size, mem_size, _flags, _align = struct.unpack_from(
            "<IIIIIIII", raw, phoff + index * phentsize
        )
        if p_type == 1:
            if offset + file_size > len(raw) or file_size > mem_size:
                raise AssertionError("fixture has an invalid PT_LOAD bound")
            loads.append((offset, vaddr, file_size, mem_size))
    if not loads:
        raise AssertionError("fixture has no PT_LOAD segment")
    emulator: Any = unicorn.Uc(UC_ARCH_ARM, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    mapped_pages: set[int] = set()
    for offset, vaddr, file_size, mem_size in loads:
        start = vaddr & ~(_PAGE_SIZE - 1)
        end = (vaddr + mem_size + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
        for page in range(start, end, _PAGE_SIZE):
            if page not in mapped_pages:
                emulator.mem_map(page, _PAGE_SIZE, UC_PROT_ALL)
                mapped_pages.add(page)
        if file_size:
            emulator.mem_write(vaddr, raw[offset : offset + file_size])
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_map(_RETURN_ADDRESS, _PAGE_SIZE, UC_PROT_ALL)
    return emulator, loads


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    binary._functions_cache = None


def _run_target(emulator: Any, target: int, plt: int) -> tuple[tuple[int, tuple[int, ...], int, int], tuple[int, ...]]:
    calls: list[int] = []
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | (1 << 30))
    emulator.reg_write(arm_const.UC_ARM_REG_SP, _STACK_BASE + _PAGE_SIZE - 16)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _RETURN_ADDRESS)

    def intercept_import(uc: Any, address: int, _size: int, _user_data: Any) -> None:
        if address == plt:
            calls.append(uc.reg_read(arm_const.UC_ARM_REG_R0))
            uc.reg_write(arm_const.UC_ARM_REG_R0, 0x40)
            uc.reg_write(arm_const.UC_ARM_REG_PC, uc.reg_read(arm_const.UC_ARM_REG_LR))
        elif address == _RETURN_ADDRESS:
            uc.emu_stop()

    hook = emulator.hook_add(unicorn.UC_HOOK_CODE, intercept_import)
    try:
        emulator.emu_start(target, 0, count=64)
    finally:
        emulator.hook_del(hook)
    state = (
        emulator.reg_read(arm_const.UC_ARM_REG_R0),
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(1, 13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
    )
    expect(len(calls) == _EXPECTED_IMPORT_CALLS, {"calls": calls, "target": hex(target), "plt": hex(plt)})
    expect(tuple(calls) == _EXPECTED_IMPORT_ARGUMENTS, {"calls": calls, "expected": _EXPECTED_IMPORT_ARGUMENTS})
    return state, tuple(calls)


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_preserves_emulated_call(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path)
    original_image = target_path.read_bytes()
    emulator, _loads = _load_elf32(target_path)
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        target = next(item for item in binary.get_functions() if item.get("name") == "sym.imported_target")
        imports = ImportTableObfuscationPass()._get_imports(binary, "ELF")
        imported = next(item for item in imports if item.get("name") == "puts")
        target_address = int(target["addr"])
        plt_address = int(imported["address"])
        before = _run_target(emulator, target_address, plt_address)
        mutation = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        result = mutation.apply(binary)
        support = mutation.get_support()
        binary.save()
    transformed_image = target_path.read_bytes()
    after_emulator, _transformed_loads = _load_elf32(target_path)
    after = _run_target(after_emulator, target_address, plt_address)
    expect(support.supports("ELF", "arm"), support)
    expect(result.get("imports_obfuscated") == 1, result)
    expect(transformed_image != original_image, "saved fixture must contain the applied mutation")
    expect(before == after, {"before": before, "after": after})
    expect(before[1] == after[1] == _EXPECTED_IMPORT_ARGUMENTS, {"before": before, "after": after})


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path)
    original_image = target_path.read_bytes()
    emulator, _loads = _load_elf32(target_path)
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        target = next(item for item in binary.get_functions() if item.get("name") == "sym.imported_target")
        imports = ImportTableObfuscationPass()._get_imports(binary, "ELF")
        imported = next(item for item in imports if item.get("name") == "puts")
        before = _run_target(emulator, int(target["addr"]), int(imported["address"]))
        mutation = ImportTableObfuscationPass({"probability": 0.0, "max_imports": 1, "seed": 20261207})
        result = mutation.apply(binary)
        binary.save()

    expect(result.get("imports_obfuscated") == 0, result)
    expect(not mutation.get_records(), "probability=0 retained import-obfuscation records")
    expect(target_path.read_bytes() == original_image, "probability=0 changed the complete ELF ARM32 image")
    after_emulator, _transformed_loads = _load_elf32(target_path)
    after = _run_target(after_emulator, int(target["addr"]), int(imported["address"]))
    expect(before == after, {"before": before, "after": after})


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_rejects_shared_page_permission_mismatch(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path)
    image = bytearray(target_path.read_bytes())
    phoff = struct.unpack_from("<I", image, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 42)
    writable_loads = []
    for index in range(phnum):
        header_offset = phoff + index * phentsize
        values = struct.unpack_from("<IIIIIIII", image, header_offset)
        if values[0] == _ELF_PT_LOAD and values[6] == _ELF_PF_RW:
            writable_loads.append((header_offset, values))
    expect(len(writable_loads) == _EXPECTED_RW_LOADS, writable_loads)
    large_offset, large = max(writable_loads, key=lambda item: item[1][5])
    small_offset, small = min(writable_loads, key=lambda item: item[1][5])
    struct.pack_into("<I", image, large_offset + 20, large[5] + 0x10)
    struct.pack_into("<I", image, small_offset + 4, small[1] + 0x1000)
    struct.pack_into("<I", image, small_offset + 24, 5)
    target_path.write_bytes(image)
    before = target_path.read_bytes()

    with Binary(target_path, writable=True) as binary:
        result = ImportTableObfuscationPass().apply(binary)
        binary.save()

    expect(result.get("skipped") is True, result)
    expect(target_path.read_bytes() == before, "ambiguous shared-page permissions must not be mutated")


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_rejects_pie_without_writes(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path, pie=True)
    before = target_path.read_bytes()
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        result = ImportTableObfuscationPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result.get("skipped") is True, result)
    expect(target_path.read_bytes() == before, "unsupported PIE image was modified")


@pytest.mark.integration
@pytest.mark.parametrize("cave_case", ("symbol", "xref", "entry"))
def test_elf_arm32_import_obfuscation_rejects_claimed_cave_without_writes(cave_case: str, tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path, cave_case=cave_case if cave_case != "entry" else "")
    if cave_case == "entry":
        with Binary(target_path, writable=False) as binary:
            _analyze(binary)
            caves = ImportTableObfuscationPass()._find_elf_arm32_caves(binary)
            expect(bool(caves), "fixture has no eligible cave before entrypoint injection")
            entrypoint = caves[0].address
        image = bytearray(target_path.read_bytes())
        struct.pack_into("<I", image, 24, entrypoint)
        target_path.write_bytes(image)
    before = target_path.read_bytes()
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        mutation = ImportTableObfuscationPass({"probability": 1.0, "seed": 20261207})
        caves = mutation._find_elf_arm32_caves(binary)
        result = mutation.apply(binary)
        binary.save()
    expect(not caves, {"case": cave_case, "caves": caves})
    expect(result.get("imports_obfuscated", 0) == 0, result)
    expect(target_path.read_bytes() == before, f"{cave_case} cave rejection changed the ELF image")


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_rejects_conditional_import_references_without_writes(
    tmp_path: Path,
) -> None:
    target_path = _build_fixture(tmp_path, call_case="conditional")
    before = target_path.read_bytes()
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        mutation = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        imports = mutation._get_imports(binary, "ELF")
        imported = next(item for item in imports if item.get("name") == "puts")
        caves = mutation._find_elf_arm32_caves(binary)
        xrefs = mutation._find_call_xrefs(binary, int(imported["address"]))
        result = mutation.apply(binary)
        binary.save()

    expect(bool(caves), "fixture must retain a guarded cave while rejecting call references")
    expect(not xrefs, f"conditional BL references were accepted as unconditional calls: {xrefs!r}")
    expect(result.get("imports_obfuscated", 0) == 0, result)
    expect(not mutation.get_records(), "invalid import references retained mutation records")
    expect(target_path.read_bytes() == before, "invalid import references changed the ELF image")


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_restores_partial_callsite_failure(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path)
    before = target_path.read_bytes()
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        mutation = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        result = mutation.apply(_FailThirdWrite(binary))
        binary.save()
    expect(result.get("imports_obfuscated") == 0, result)
    expect(target_path.read_bytes() == before, "partial call-site write was not fully rolled back")


@pytest.mark.integration
def test_elf_arm32_import_obfuscation_restores_partial_stub_failure(tmp_path: Path) -> None:
    target_path = _build_fixture(tmp_path)
    before = target_path.read_bytes()
    with Binary(target_path, writable=True) as binary:
        _analyze(binary)
        mutation = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 1, "seed": 20261207})
        result = mutation.apply(_FailFirstWrite(binary))
        binary.save()
    expect(result.get("imports_obfuscated") == 0, result)
    expect(target_path.read_bytes() == before, "partial stub write was not fully rolled back")
