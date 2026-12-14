from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_elf_aarch64.s"
_CODE = 0x1000
_STOP = 0x18000
_STACK = 0x20000
_PAGE = 0x1000
_PT_GNU_STACK = 0x6474E551
_PT_DYNAMIC = 2
_SHT_RELA = 4


@pytest.fixture
def elf_aarch64(tmp_path: Path) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if not clang or not linker or not r2:
        pytest.skip("ELF AArch64 short-jump integration requires clang, ld.lld, and radare2")
    obj = tmp_path / "short_jump.o"
    binary = tmp_path / "short_jump"
    subprocess.run([clang, "--target=aarch64-linux-gnu", "-c", str(_SOURCE), "-o", str(obj)], check=True)  # noqa: S603
    subprocess.run(  # noqa: S603
        [
            linker,
            "-m",
            "aarch64elf",
            "--image-base=0x10000",
            "-Ttext=0x11000",
            "-e",
            "short_jump_leaf",
            "--no-dynamic-linker",
            "-static",
            str(obj),
            "-o",
            str(binary),
        ],
        check=True,
    )
    return binary


def _full_state(code: bytes, value: int, nzcv: int) -> tuple[object, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE, _PAGE)
    emulator.mem_write(_CODE, code)
    emulator.mem_map(_STACK, _PAGE)
    emulator.mem_write(_STACK, bytes(range(256)) * 16)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x1000 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _STOP)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK + _PAGE - 16)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_CODE, _STOP, count=256)
    result = (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
        bytes(emulator.mem_read(_STACK, _PAGE)),
    )
    emulator.emu_stop()
    return result


@pytest.mark.integration
def test_elf_aarch64_file_offset_accepts_both_radare2_address_forms(elf_aarch64: Path) -> None:
    with Binary(elf_aarch64) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        section = next(section for section in binary.get_sections() if section.get("name") == ".text")
        address = int(function["addr"])
        image_base = ShortJumpPatchingPass._elf_image_base(elf_aarch64.read_bytes())
        if image_base is None:
            raise AssertionError("linked fixture has no PT_LOAD base")
        alternate_address = address + image_base if address < image_base else address - image_base
        expected = int(section["paddr"]) + address - int(section["vaddr"])

        offsets = (
            ShortJumpPatchingPass._elf_executable_file_offset(binary, address, 8),
            ShortJumpPatchingPass._elf_executable_file_offset(binary, alternate_address, 8),
        )

    expect(offsets == (expected, expected), f"address forms resolved to {offsets}, expected {expected}")


@pytest.mark.integration
def test_elf_aarch64_short_jump_patching_preserves_full_emulated_state(elf_aarch64: Path) -> None:
    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        address = int(function["addr"])
        original = binary.read_bytes(address, int(function["size"]))
        values = (0, 1, 2, 0x7FFFFFFF, 0xFFFFFFFFFFFFFFFF)
        flags = tuple(value << 28 for value in range(16))
        before = [_full_state(original, value, nzcv) for value in values for nzcv in flags]

        mutation_pass = ShortJumpPatchingPass()
        expect(mutation_pass.get_support().supports("ELF", "arm64"))
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(address, int(function["size"]))
        after = [_full_state(mutated, value, nzcv) for value in values for nzcv in flags]

    expect(result["total_patched"] == 1, result)
    expect(mutated != original)
    expect(before == after, "ELF AArch64 short-jump patch changed complete emulated machine state")


@pytest.mark.integration
def test_elf_aarch64_probability_zero_is_full_image_noop(elf_aarch64: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original_image = elf_aarch64.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 0.0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained ELF AArch64 patch records")
    expect(not writes, f"probability=0 attempted binary writes: {writes!r}")
    expect(elf_aarch64.read_bytes() == original_image, "probability=0 changed the complete ELF AArch64 image")


@pytest.mark.parametrize("unsafe_kind", ("dynamic", "relocation", "no_slack"))
@pytest.mark.integration
def test_elf_aarch64_unsafe_image_is_rejected_without_writes(elf_aarch64: Path, unsafe_kind: str) -> None:
    image = bytearray(elf_aarch64.read_bytes())
    if unsafe_kind == "dynamic":
        phoff = struct.unpack_from("<Q", image, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", image, 54)
        stack_header = next(
            phoff + index * phentsize
            for index in range(phnum)
            if struct.unpack_from("<I", image, phoff + index * phentsize)[0] == _PT_GNU_STACK
        )
        struct.pack_into("<I", image, stack_header, _PT_DYNAMIC)
    elif unsafe_kind == "relocation":
        section_offset = struct.unpack_from("<Q", image, 40)[0]
        section_size = struct.unpack_from("<H", image, 58)[0]
        relocation_offset = len(image)
        image.extend(struct.pack("<QQq", 0x11004, 0, 0))
        comment_header = section_offset + 2 * section_size  # .comment in the tiny linked fixture
        expect(struct.unpack_from("<I", image, comment_header + 4)[0] != _SHT_RELA)
        struct.pack_into("<I", image, comment_header + 4, _SHT_RELA)
        struct.pack_into("<Q", image, comment_header + 24, relocation_offset)
        struct.pack_into("<Q", image, comment_header + 32, 24)
        struct.pack_into("<Q", image, comment_header + 56, 24)
    else:
        image[0x1004:0x1008] = b"\x00\x00\x00\x00"  # replace the required NOP slack
    elf_aarch64.write_bytes(image)
    original = elf_aarch64.read_bytes()

    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        result = ShortJumpPatchingPass().apply(binary)
        expect(result["total_patched"] == 0, result)
    expect(elf_aarch64.read_bytes() == original)


@pytest.mark.integration
def test_elf_aarch64_partial_patch_write_is_rolled_back(elf_aarch64: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original_image = elf_aarch64.read_bytes()
    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        address = int(function["addr"])
        size = int(function["size"])
        original = binary.read_bytes(address, size)
        write_bytes = binary.write_bytes
        failed = False

        def partial_write(write_address: int, data: bytes) -> bool:
            nonlocal failed
            if write_address == address and data != original and not failed:
                failed = True
                expect(write_bytes(write_address, data[:4]))
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = ShortJumpPatchingPass().apply(binary)
        binary.save()
        expect(failed)
        expect(result["total_patched"] == 0, result)
        expect(binary.read_bytes(address, size) == original)
    expect(elf_aarch64.read_bytes() == original_image, "partial patch rollback changed the complete ELF image")


@pytest.mark.integration
def test_elf_aarch64_validator_rejection_restores_full_image(elf_aarch64: Path) -> None:
    original_image = elf_aarch64.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = ShortJumpPatchingPass()

    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "ELF AArch64 short-jump patch did not reach validator rejection")
    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained ELF AArch64 patch records")
    expect(elf_aarch64.read_bytes() == original_image, "validator rejection changed the full ELF AArch64 image")


@pytest.mark.integration
def test_elf_aarch64_validator_exception_restores_full_image(elf_aarch64: Path) -> None:
    original_image = elf_aarch64.read_bytes()
    mutation_pass = ShortJumpPatchingPass()

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("injected ELF AArch64 validator failure")

    with Binary(elf_aarch64, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError, match="injected ELF AArch64 validator failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception rollback retained ELF AArch64 patch records")
    expect(elf_aarch64.read_bytes() == original_image, "validator exception changed the full ELF AArch64 image")
