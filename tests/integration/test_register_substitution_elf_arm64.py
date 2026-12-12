"""Native differential checks for ELF AArch64 register substitution."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_IMAGE_BASE = 0x100000
_STACK_BASE = 0x70000000
_PAGE_SIZE = 0x1000
_PROGRAM_HEADER_SIZE = 56
_ELF_MACHINE_AARCH64 = 183
_SVC_INTERRUPT = 2
_EXIT_SYSCALL = 93
_WRAPAROUND_INPUT = 0xFFFFFFFE
_INJECT_FAILURE_ON_WRITE = 2
_PARTIAL_WRITE_LENGTH = 2
_MIN_ROLLBACK_WRITES = 2


class _PartialWrite:
    """Inject a single partial backing-store write into the real ELF binary."""

    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._writes = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._writes += 1
        if self._writes == _INJECT_FAILURE_ON_WRITE:
            self._binary.write_bytes(address, data[:_PARTIAL_WRITE_LENGTH])
            return False
        return self._binary.write_bytes(address, data)


def _compiler() -> tuple[str, list[str]] | None:
    is_linux = platform.system() == "Linux"
    machine = platform.machine().lower()
    if is_linux and machine in {"x86_64", "amd64"}:
        compiler = shutil.which("aarch64-linux-gnu-gcc")
        return (compiler, []) if compiler else None
    if is_linux and machine in {"aarch64", "arm64"}:
        compiler = shutil.which("clang") or shutil.which("cc")
        return (compiler, []) if compiler else None
    if platform.system() == "Darwin" and machine in {"arm64", "aarch64"}:
        compiler = shutil.which("clang")
        linker = shutil.which("ld.lld")
        if compiler and linker:
            return compiler, ["--target=aarch64-linux-gnu", "-fuse-ld=lld"]
    return None


def _require_arm64_execution() -> tuple[str, list[str]]:
    compiler = _compiler()
    machine = platform.machine().lower()
    native_arm64 = platform.system() == "Linux" and machine in {"aarch64", "arm64"}
    emulated_arm64 = (
        platform.system() == "Linux" and machine in {"x86_64", "amd64"} and shutil.which("qemu-aarch64") is not None
    )
    unicorn_available = platform.system() == "Darwin" and machine in {"arm64", "aarch64"}
    if compiler is None or not (native_arm64 or emulated_arm64 or unicorn_available):
        pytest.skip("ELF AArch64 differential execution requires Linux AArch64, Linux qemu-aarch64, or macOS Unicorn")
    return compiler


def _build_fixture(tmp_path: Path, compiler: tuple[str, list[str]], initial_value: int) -> Path:
    source = tmp_path / "register_substitution_arm64.S"
    input_instruction = "    movn w0, #1\n" if initial_value == _WRAPAROUND_INPUT else f"    mov w0, #{initial_value}\n"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        f"{input_instruction}"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    adds w1, w0, #2\n"
        "    csel w0, w1, w0, cs\n"
        "    ret\n"
        ".size compute, .-compute\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "register_substitution_arm64"
    run_command(
        [
            compiler[0],
            *compiler[1],
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _emulate_arm64(path: Path) -> int:
    raw = path.read_bytes()
    if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 18)[0] != _ELF_MACHINE_AARCH64:
        raise AssertionError("fixture must be a little-endian ELF64 AArch64 image")
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", raw, 54)
    if phentsize != _PROGRAM_HEADER_SIZE or phoff + phentsize * phnum > len(raw):
        raise AssertionError("fixture has out-of-bounds ELF program headers")

    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped_pages: set[int] = set()
    for index in range(phnum):
        p_type, _, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + index * phentsize
        )
        if p_type != 1:
            continue
        if p_offset + p_filesz > len(raw) or p_filesz > p_memsz:
            raise AssertionError("fixture has an invalid PT_LOAD bound")
        start = (p_vaddr + _IMAGE_BASE) & ~(_PAGE_SIZE - 1)
        end = (p_vaddr + _IMAGE_BASE + max(p_memsz, p_filesz) + _PAGE_SIZE - 1) & ~(_PAGE_SIZE - 1)
        for page in range(start, end, _PAGE_SIZE):
            if page not in mapped_pages:
                emulator.mem_map(page, _PAGE_SIZE)
                mapped_pages.add(page)
        emulator.mem_write(p_vaddr + _IMAGE_BASE, raw[p_offset : p_offset + p_filesz])
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE * 2)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + _PAGE_SIZE * 2 - 16)
    entry = struct.unpack_from("<Q", raw, 24)[0] + _IMAGE_BASE
    exit_codes: list[int] = []

    def handle_interrupt(machine: Uc, interrupt: int, _user_data: Any) -> None:
        if interrupt == _SVC_INTERRUPT and machine.reg_read(arm64_const.UC_ARM64_REG_X8) == _EXIT_SYSCALL:
            exit_codes.append(int(machine.reg_read(arm64_const.UC_ARM64_REG_X0)))
            machine.emu_stop()

    emulator.hook_add(UC_HOOK_INTR, handle_interrupt)
    emulator.emu_start(entry, 0, count=10_000)
    if not exit_codes:
        raise AssertionError("ELF AArch64 fixture did not exit")
    return exit_codes[0]


def _run_arm64(path: Path) -> tuple[int, str, str]:
    if platform.system() == "Darwin":
        return _emulate_arm64(path), "", ""
    if platform.machine().lower() in {"x86_64", "amd64"}:
        emulator = shutil.which("qemu-aarch64")
        if emulator is None:
            raise RuntimeError("qemu-aarch64 is required for the ELF AArch64 differential fixture")
        result = run_command([emulator, path], text=True, timeout=30)
    else:
        result = run_command([path], text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.parametrize(("initial_value", "expected_exit"), [(40, 40), (_WRAPAROUND_INPUT, 0)])
def test_elf_arm64_register_substitution_preserves_carry_and_multiple_inputs(
    tmp_path: Path, initial_value: int, expected_exit: int
) -> None:
    compiler = _require_arm64_execution()
    binary_path = _build_fixture(tmp_path, compiler, initial_value)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    expect(original[0] == expected_exit, f"unexpected baseline result: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_address = int(text["vaddr"])
        text_file_offset = int(text["paddr"])
        mutation_pass = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = list(mutation_pass.get_records())
        binary.save()

    mutated_image = binary_path.read_bytes()
    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] > 0, f"register substitution was not applied: {result!r}")
    expect(
        mutated == original == (expected_exit, "", ""),
        f"register substitution changed native AArch64 behavior: {original!r}, {mutated!r}",
    )
    expect(records, "register substitution did not produce mutation records")
    expect(
        all("adds " in record.original_disasm or "csel " in record.original_disasm for record in records),
        f"unexpected AArch64 substitution records: {records!r}",
    )
    expected_file_offsets = {
        text_file_offset + (record.start_address - text_address) + index
        for record in records
        for index, (before, after) in enumerate(
            zip(bytes.fromhex(record.original_bytes), bytes.fromhex(record.mutated_bytes), strict=True)
        )
        if before != after
    }
    changed_file_offsets = {
        index
        for index, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    expect(
        changed_file_offsets == expected_file_offsets,
        f"rewrite changed bytes outside its records: {changed_file_offsets=}, {expected_file_offsets=}",
    )


def test_elf_arm64_register_substitution_probability_zero_is_a_noop(tmp_path: Path) -> None:
    compiler = _require_arm64_execution()
    binary_path = _build_fixture(tmp_path, compiler, 40)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 0.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"probability=0 mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the ELF image")
    expect(mutated == original, "probability=0 changed native AArch64 execution")


def test_elf_arm64_register_substitution_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    compiler = _require_arm64_execution()
    original_path = _build_fixture(tmp_path, compiler, 40)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "register-substitution-rollback")
    working_path = session.start(original_path)
    mutation_pass = RegisterSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0, f"rejected mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "rejected register substitution retained records")
    expect(working_path.read_bytes() == original_image, "validation rejection did not restore the full ELF image")
    expect(
        rejected == original,
        "validation rejection changed native AArch64 execution",
    )
    expect(session.cleanup(), "register-substitution rollback session cleanup failed")


def test_elf_arm64_register_substitution_partial_write_restores_full_image(tmp_path: Path) -> None:
    compiler = _require_arm64_execution()
    binary_path = _build_fixture(tmp_path, compiler, 40)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        partial_writer = _PartialWrite(binary)
        mutation_pass = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(partial_writer)
        binary.save()

    after = _run_arm64(binary_path)
    expect(
        partial_writer._writes > _MIN_ROLLBACK_WRITES,
        "injected partial write did not trigger rollback writes",
    )
    expect(result["mutations_applied"] == 0, f"partial write was counted as a mutation: {result!r}")
    expect(not mutation_pass.get_records(), "partial write left mutation records behind")
    expect(binary_path.read_bytes() == original_image, "partial write rollback did not restore the full ELF image")
    expect(after == original, "partial write rollback changed native AArch64 execution")
