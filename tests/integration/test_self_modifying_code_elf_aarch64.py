"""Bounded ELF64 AArch64 self-modifying-code evidence under Unicorn and native Linux."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
    arm64_const,
)

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.relocations.cave_injector import CodeCaveInjector
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_FIXTURE = _FIXTURE_DIR / "self_modifying_code_elf_aarch64.s"
_LINKER_SCRIPT = _FIXTURE_DIR / "self_modifying_code_elf_aarch64.ld"
_PAGE_SIZE = 0x1000
_TARGET_PAGE = 0x201000
_PF_X = 1
_PF_R = 4
_CAVE = 0x202000
_CACHE_INVALIDATE = _CAVE + 0x244
_WRITE_PROBE = 0x203000
_STACK = 0x70000000
_STOP = 0x500000
_SVC_INTERRUPT = 2
_SYS_MPROTECT = 226
_SYS_EXIT = 93
_EXPECTED_EXIT = 42
_RUNTIME_CONFIG = {
    "max_functions": 1,
    "probability": 1.0,
    "seed": 1337,
    "single_threaded_initialization": True,
}


def _build_fixture(tmp_path: Path) -> Path:
    if platform.system() == "Linux" and platform.machine().lower() in {"aarch64", "arm64"}:
        compiler = shutil.which("cc")
        if compiler is None:
            pytest.skip("a native AArch64 C compiler is required for the ELF AArch64 fixture")
        output = tmp_path / "self_modifying_code_elf_aarch64"
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-no-pie",
                f"-Wl,-T,{_LINKER_SCRIPT}",
                "-Wl,-e,_start",
                "-x",
                "assembler",
                "-o",
                output,
                _FIXTURE,
            ],
            check=True,
            text=True,
            timeout=30,
        )
        return output

    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for the ELF AArch64 fixture")
    output = tmp_path / "self_modifying_code_elf_aarch64"
    run_command(
        [
            clang,
            "--target=aarch64-linux-gnu",
            "-fuse-ld=lld",
            "-nostdlib",
            "-static",
            f"-Wl,-T,{_LINKER_SCRIPT}",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            output,
            _FIXTURE,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    return output


def _require_native_linux_aarch64() -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"aarch64", "arm64"}:
        pytest.skip("native Linux AArch64 is required for this self-modifying-code evidence")


def _target_function_diagnostics(binary: Binary) -> dict[str, Any]:
    functions = binary.get_functions()
    symbols = binary.r2.cmdj("isj") or []
    target_functions = [
        function
        for function in functions
        if function.get("name") == "sym.target" or function.get("addr", function.get("offset")) == _TARGET_PAGE
    ]
    target = target_functions[0] if target_functions else None
    address = target.get("addr", target.get("offset")) if target else None
    size = target.get("size") if target else None
    caves = CodeCaveInjector(binary).find_executable_caves(min_size=612)
    checks: dict[str, bool] = {}
    if isinstance(address, int) and isinstance(size, int):
        checks = {
            "runtime": SelfModifyingCodePass._elf_arm64_runtime_supported(binary),
            "straight_line": SelfModifyingCodePass._has_straight_line_arm64_body(binary, address, size),
            "file_backed": SelfModifyingCodePass._elf_arm64_text_range_is_file_backed(binary, address, size),
            "page_layout": SelfModifyingCodePass._elf_arm64_page_layout_supported(binary, address, size),
            "can_encrypt": SelfModifyingCodePass._can_encrypt_elf_arm64_function(binary, address, size),
        }
        candidate = SelfModifyingCodePass._find_elf_arm64_cave(CodeCaveInjector(binary), binary, address, 612)
    else:
        candidate = None
    return {
        "analysis_level": binary._analysis_level,
        "architecture": binary.get_arch_info(),
        "target_functions": [
            {
                "name": function.get("name"),
                "address": function.get("addr", function.get("offset")),
                "size": function.get("size"),
            }
            for function in target_functions
        ],
        "checks": checks,
        "disassembly": (
            [(item.get("offset", item.get("addr")), item.get("disasm")) for item in binary.get_function_disasm(address)]
            if isinstance(address, int)
            else []
        ),
        "caves": [(hex(cave.address), cave.size) for cave in caves],
        "candidate_cave": hex(candidate.address) if candidate is not None else None,
        "target_symbols": [
            {key: symbol.get(key) for key in ("name", "type", "vaddr", "size")}
            for symbol in symbols
            if symbol.get("name") == "target" or symbol.get("vaddr") == _TARGET_PAGE
        ],
    }


def _emulate(  # noqa: PLR0912, PLR0915
    path: Path, initial_nzcv: int = 0, fail_mprotect_call: int | None = None
) -> tuple[int | None, tuple[tuple[int, int, int], ...], bool, str | None, tuple[int, ...]]:
    raw = path.read_bytes()
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 54)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped: set[int] = set()
    page_protections: dict[int, int] = {}
    for index in range(phnum):
        kind, flags, offset, address, _physical, file_size, mem_size, _align = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + index * phentsize
        )
        if kind != 1:
            continue
        start = address & ~(_PAGE_SIZE - 1)
        end = (address + max(file_size, mem_size) + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
        protection = 0
        if flags & 4:
            protection |= UC_PROT_READ
        if flags & 2:
            protection |= UC_PROT_WRITE
        if flags & 1:
            protection |= UC_PROT_EXEC
        for page in range(start, end, _PAGE_SIZE):
            if page not in mapped:
                emulator.mem_map(page, _PAGE_SIZE)
                mapped.add(page)
            page_protections[page] = page_protections.get(page, 0) | protection
        emulator.mem_write(address, raw[offset : offset + file_size])
    for page, protection in page_protections.items():
        emulator.mem_protect(page, _PAGE_SIZE, protection)
    emulator.mem_map(_STACK, _PAGE_SIZE * 2)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK + _PAGE_SIZE * 2 - 16)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, initial_nzcv)
    exits: list[int] = []
    protections: list[tuple[int, int, int]] = []
    cache_invalidations: list[int] = []
    syscall_error: str | None = None

    def handle_interrupt(machine: Uc, interrupt: int, _user_data: Any) -> None:
        if interrupt != _SVC_INTERRUPT:
            nonlocal syscall_error
            syscall_error = (
                f"interrupt {interrupt} at 0x{machine.reg_read(arm64_const.UC_ARM64_REG_PC):x} "
                f"with NZCV=0x{machine.reg_read(arm64_const.UC_ARM64_REG_NZCV):x}"
            )
            machine.emu_stop()
            return
        syscall = machine.reg_read(arm64_const.UC_ARM64_REG_X8)
        if syscall == _SYS_MPROTECT:
            address = int(machine.reg_read(arm64_const.UC_ARM64_REG_X0))
            length = int(machine.reg_read(arm64_const.UC_ARM64_REG_X1))
            protection = int(machine.reg_read(arm64_const.UC_ARM64_REG_X2))
            protections.append(
                (
                    address,
                    length,
                    protection,
                )
            )
            if fail_mprotect_call == len(protections):
                machine.reg_write(arm64_const.UC_ARM64_REG_X0, -1)
                return
            page_start = address & ~(_PAGE_SIZE - 1)
            page_end = (address + length + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
            try:
                machine.mem_protect(page_start, page_end - page_start, protection)
            except UcError:
                machine.reg_write(arm64_const.UC_ARM64_REG_X0, -1)
            else:
                machine.reg_write(arm64_const.UC_ARM64_REG_X0, 0)
        elif syscall == _SYS_EXIT:
            exits.append(machine.reg_read(arm64_const.UC_ARM64_REG_X0))
            machine.emu_stop()
        else:
            raise AssertionError(f"unexpected AArch64 syscall {syscall}")

    def handle_code(machine: Uc, address: int, _size: int, _user_data: Any) -> None:
        if address == _CACHE_INVALIDATE:
            cache_line = int(machine.reg_read(arm64_const.UC_ARM64_REG_X0))
            cache_invalidations.append(cache_line)
            machine.ctl_remove_cache(cache_line, cache_line + 4)

    emulator.hook_add(UC_HOOK_INTR, handle_interrupt)
    emulator.hook_add(UC_HOOK_CODE, handle_code)
    try:
        emulator.emu_start(struct.unpack_from("<Q", raw, 24)[0], 0, count=20_000)
    except UcError as error:
        if fail_mprotect_call is None:
            raise
        syscall_error = f"{type(error).__name__}: {error}"
    if fail_mprotect_call is not None:
        if syscall_error is None:
            raise AssertionError(f"mprotect failure {fail_mprotect_call} did not stop the decryptor")
        emulator.reg_write(arm64_const.UC_ARM64_REG_X0, 0x201000)
        emulator.reg_write(arm64_const.UC_ARM64_REG_X1, 0x1122334455667788)
        emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP)
        try:
            emulator.emu_start(_WRITE_PROBE, _STOP, count=8)
            write_protected = False
        except UcError:
            write_protected = True
        return None, tuple(protections), write_protected, syscall_error, tuple(cache_invalidations)
    if syscall_error is not None:
        raise AssertionError(f"unexpected AArch64 runtime failure: {syscall_error}")
    if len(exits) != 1:
        raise AssertionError(
            f"ELF AArch64 image did not exit exactly once; PC=0x{emulator.reg_read(arm64_const.UC_ARM64_REG_PC):x} "
            f"NZCV=0x{emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV):x} protections={protections!r}"
        )
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, 0x201000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X1, 0x1122334455667788)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP)
    try:
        emulator.emu_start(_WRITE_PROBE, _STOP, count=8)
        write_protected = False
    except UcError:
        write_protected = True
    return int(exits[0]), tuple(protections), write_protected, None, tuple(cache_invalidations)


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_mutates_and_preserves_exit_code(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    initial_flags = tuple(value << 28 for value in range(16))
    before = tuple(_emulate(path, value) for value in initial_flags)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze()
        mutation = SelfModifyingCodePass(config=_RUNTIME_CONFIG)
        result = mutation.apply(binary)
        expect(mutation.get_support().supports("ELF", "arm64"))
    expect(result["functions_encrypted"] == 1, f"ELF AArch64 mutation was not applied: {result!r}")
    expect(path.read_bytes() != original, "ELF AArch64 mutation produced no file changes")
    after = tuple(_emulate(path, value) for value in initial_flags)
    expect(
        all(result[0] == _EXPECTED_EXIT for result in (*before, *after)),
        "ELF AArch64 decryptor changed the program result or inherited NZCV behavior",
    )
    expect(
        all(result[1] == ((0x201000, 16, 3), (0x201000, 16, 5)) for result in after),
        f"ELF AArch64 stub did not transition the target page RW→RX: {after!r}",
    )
    expect(all(result[2] for result in after), "ELF AArch64 target remained writable after restoring RX")
    expect(
        all(result[4] == (0x201000, 0x201004, 0x201008, 0x20100C) for result in after),
        f"ELF AArch64 instruction cache range was not invalidated: {after!r}",
    )


@pytest.mark.integration
def test_elf_aarch64_cave_search_ignores_zero_size_section_symbols(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        target = next(item for item in binary.get_functions() if item.get("name") == "sym.target")
        cave = next(item for item in CodeCaveInjector(binary).find_executable_caves(min_size=612))
        real_cmdj = binary.r2.cmdj

        def cmdj(command: str) -> Any:
            result = real_cmdj(command)
            if command == "isj":
                result.append({"name": cave.section, "type": "SECT", "vaddr": cave.address, "size": 0})
            return result

        monkeypatch.setattr(binary.r2, "cmdj", cmdj)
        selected = SelfModifyingCodePass._find_elf_arm64_cave(CodeCaveInjector(binary), binary, target["addr"], 612)

    expect(selected is not None, "zero-size section symbol incorrectly claimed the executable code cave")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_preserves_native_exit_code_and_syscalls(tmp_path: Path) -> None:
    _require_native_linux_aarch64()

    path = _build_fixture(tmp_path)
    original_bytes = path.read_bytes()
    original = run_command([path], text=True, timeout=30)
    mutation = SelfModifyingCodePass(config=_RUNTIME_CONFIG)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        diagnostics = _target_function_diagnostics(binary)
        result = mutation.apply(binary)
        binary.save()

    mutated_bytes = path.read_bytes()
    mutated = run_command([path], text=True, timeout=30)
    expect(
        result["functions_encrypted"] == 1,
        f"native AArch64 mutation was not applied: {result!r}; analysis={diagnostics!r}",
    )
    expect(mutated_bytes != original_bytes, "native AArch64 mutation produced no file changes")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_EXPECTED_EXIT, "", ""),
        f"native AArch64 kernel transition changed execution: {original!r} != {mutated!r}",
    )


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_native_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_native_linux_aarch64()
    path = _build_fixture(tmp_path)
    original_image = path.read_bytes()
    original = run_command([path], text=True, timeout=30)
    mutation = SelfModifyingCodePass(config={**_RUNTIME_CONFIG, "probability": 0.0})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        binary.save()

    expect(result["functions_encrypted"] == 0, f"probability-zero run encrypted a function: {result!r}")
    expect(not mutation.get_records(), "probability-zero run produced a mutation record")
    expect(path.read_bytes() == original_image, "probability-zero run changed the full ELF image")
    unchanged = run_command([path], text=True, timeout=30)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (_EXPECTED_EXIT, "", ""),
        f"probability-zero image changed native execution: {original!r} != {unchanged!r}",
    )


@pytest.mark.integration
@pytest.mark.parametrize("failed_call", (1, 2))
def test_elf_aarch64_self_modifying_code_traps_on_mprotect_failure(tmp_path: Path, failed_call: int) -> None:
    path = _build_fixture(tmp_path)
    with Binary(path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config=_RUNTIME_CONFIG).apply(binary)
    expect(result["functions_encrypted"] == 1, f"ELF AArch64 mutation was not applied: {result!r}")
    failure = _emulate(path, fail_mprotect_call=failed_call)
    expect(failure[0] is None and failure[3] is not None, f"mprotect failure did not trap: {failure!r}")
    expect(len(failure[1]) == failed_call, f"wrong syscall path for failure {failed_call}: {failure!r}")
    expect(
        failure[1][-1] == (0x201000, 16, 3 if failed_call == 1 else 5),
        f"wrong failed mprotect request: {failure!r}",
    )
    if failed_call == 1:
        expect(failure[2], "failed RW transition changed target page permissions")
    else:
        expect(not failure[2], "failed RX transition did not leave the page in its actual RW state")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_rejects_file_page_aliases(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    image = bytearray(path.read_bytes())
    phoff = struct.unpack_from("<Q", image, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 54)
    alias_offset = phoff + phentsize * phnum
    image[alias_offset : alias_offset + phentsize] = struct.pack(
        "<IIQQQQQQ", 1, 5, 0x11000, 0x300000, 0x11000, 0x1000, 0x1000, 0x1000
    )
    struct.pack_into("<H", image, 56, phnum + 1)
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze()
        expect(
            not SelfModifyingCodePass._elf_arm64_page_layout_supported(binary, 0x1000, 16),
            "ELF page alias was accepted for self-modifying target permissions",
        )


@pytest.mark.integration
@pytest.mark.parametrize("protected_address_kind", ("entry", "symbol", "function", "no_symbols"))
def test_elf_aarch64_self_modifying_code_rejects_owned_caves(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    protected_address_kind: str,
) -> None:
    path = _build_fixture(tmp_path)
    if protected_address_kind == "entry":
        image = bytearray(path.read_bytes())
        struct.pack_into("<Q", image, 24, 0x202000)
        path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze()
        target = next(item for item in binary.get_functions() if item.get("name") == "sym.target")
        cave = next(section for section in binary.get_sections() if section.get("name") == ".text.cave")
        cave_address = int(cave["vaddr"])
        functions = [target]
        if protected_address_kind == "function":
            functions.append({"addr": cave_address, "size": 4, "name": "fcn.protected_cave"})
        monkeypatch.setattr(binary, "get_functions", lambda: functions)
        if protected_address_kind in {"symbol", "no_symbols"}:
            real_cmdj = binary.r2.cmdj

            def include_owned_symbol(command: str, *args: Any, **kwargs: Any) -> Any:
                result = real_cmdj(command, *args, **kwargs)
                if command == "isj" and protected_address_kind == "no_symbols":
                    return []
                if command == "isj":
                    return [*result, {"name": "protected_cave", "vaddr": cave_address, "size": 4}]
                return result

            monkeypatch.setattr(binary.r2, "cmdj", include_owned_symbol)
        cave = SelfModifyingCodePass._find_elf_arm64_cave(CodeCaveInjector(binary), binary, int(target["addr"]), 16)
        expect(cave is None, f"{protected_address_kind}-owned cave was selected: {cave!r}")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_rejects_pie_without_writes(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    raw = bytearray(path.read_bytes())
    struct.pack_into("<H", raw, 16, 3)
    path.write_bytes(raw)
    before = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config=_RUNTIME_CONFIG).apply(binary)
    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == before, "unsupported PIE image was modified")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_rejects_entry_function(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    image = bytearray(path.read_bytes())
    struct.pack_into("<Q", image, 24, 0x201000)
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze()
        expect(
            not SelfModifyingCodePass._can_encrypt_elf_arm64_function(binary, 0x1000, 16),
            "ELF entry function was eligible for self-modification",
        )


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_rolls_back_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze()
        target_address = next(item["addr"] for item in binary.get_functions() if item.get("name") == "sym.target")
        real_write = binary.write_bytes
        failed = False

        def fail_entry_after_cave(address: int, data: bytes) -> bool:
            nonlocal failed
            if address == target_address + 4 and not failed:
                failed = True
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_entry_after_cave)
        result = SelfModifyingCodePass(config=_RUNTIME_CONFIG).apply(binary)
        expect(result["functions_encrypted"] == 0)
        expect(failed, "test did not reach the simulated partial body-write failure")
    expect(path.read_bytes() == original, "ELF AArch64 failed mutation did not restore original bytes")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_native_partial_write_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_linux_aarch64()
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        diagnostics = _target_function_diagnostics(binary)
        target_address = next(item["addr"] for item in binary.get_functions() if item.get("name") == "sym.target")
        real_write = binary.write_bytes
        partial_body_written = False
        mutation = SelfModifyingCodePass(config=_RUNTIME_CONFIG)

        def partially_write_body(address: int, data: bytes) -> bool:
            nonlocal partial_body_written
            if address == target_address + 4 and not partial_body_written:
                partial_body_written = True
                partial_size = max(1, len(data) // 2)
                return_value = real_write(address, data[:partial_size])
                expect(return_value, "injected partial body write did not reach the binary")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partially_write_body)
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0, f"partial write was reported as encrypted: {result!r}")
        expect(
            partial_body_written,
            f"test did not inject a partial write into the encrypted function body; analysis={diagnostics!r}",
        )
        expect(not mutation.get_records(), "failed partial write produced mutation records")
    expect(path.read_bytes() == original, "ELF AArch64 partial write did not restore the full image")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_requires_single_threaded_initialization(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    original = path.read_bytes()
    with Binary(path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0}).apply(binary)
    expect(result["functions_encrypted"] == 0 and result["skipped"] is True, result)
    expect(path.read_bytes() == original, "missing runtime-safety opt-in modified ELF AArch64")


@pytest.mark.integration
def test_elf_aarch64_self_modifying_code_rejects_execute_only_pages(tmp_path: Path) -> None:
    path = _build_fixture(tmp_path)
    image = bytearray(path.read_bytes())
    phoff = struct.unpack_from("<Q", image, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 54)
    changed = False
    for index in range(phnum):
        offset = phoff + index * phentsize
        kind, flags, _file_offset, address, _physical, _file_size, mem_size, _align = struct.unpack_from(
            "<IIQQQQQQ", image, offset
        )
        if kind == 1 and address <= _TARGET_PAGE < address + mem_size and flags & _PF_X:
            struct.pack_into("<I", image, offset + 4, flags & ~_PF_R)
            changed = True
            break
    expect(changed, "fixture has no executable segment owning the code page")
    path.write_bytes(image)
    with Binary(path, writable=True) as binary:
        binary.analyze()
        result = SelfModifyingCodePass(config=_RUNTIME_CONFIG).apply(binary)
    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == bytes(image), "execute-only ELF AArch64 page was modified")
