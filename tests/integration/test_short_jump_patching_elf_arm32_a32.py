"""Bounded Unicorn evidence for the ELF32 ARM A32 long-branch preview."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import arm_const
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_elf_arm32_a32.s"
_NOP = bytes.fromhex("00f020e3")
_CODE_PAGE = 0x2000
_STACK_BASE = 0x100000
_STOP_ADDRESS = 0x700000
_PT_GNU_STACK = 0x6474E551
_PT_ARM_EXIDX = 0x70000001
_REGISTERS = (
    *tuple(getattr(arm_const, f"UC_ARM_REG_R{i}") for i in range(13)),
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _build_fixture(output: Path) -> Path:
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None or shutil.which("r2") is None:
        pytest.skip("ELF ARM32 A32 fixture requires clang, ld.lld, and radare2")
    obj = output.with_suffix(".o")
    run_command([clang, "--target=armv7-linux-gnueabihf", "-marm", "-c", _SOURCE, "-o", obj], check=True, text=True)
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "-z",
            "max-page-size=4096",
            "--image-base=0",
            "--entry=short_jump_a32_fixture",
            "-Ttext=0x2000",
            obj,
            "-o",
            output,
        ],
        check=True,
        text=True,
    )
    return output


def _analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    binary.r2.cmd(f"af @ 0x{int(text['vaddr']):x}")
    binary._functions_cache = None


def _function(binary: Binary) -> dict[str, Any]:
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    return next(function for function in binary.get_functions() if function.get("addr") == int(text["vaddr"]))


def _run(code: bytes, entry_offset: int, value: int, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    page_start = _CODE_PAGE & ~0xFFF
    code_map_size = (len(code) + _CODE_PAGE - page_start + 0xFFF) & ~0xFFF
    emulator.mem_map(page_start, code_map_size)
    emulator.mem_write(_CODE_PAGE, code)
    emulator.mem_map(_STACK_BASE, 0x1000)
    stack_start = _STACK_BASE + 0x700
    emulator.mem_write(stack_start, bytes(range(64)))
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_R0, value)
    for register, initial in zip(_REGISTERS[1:13], range(0x11111111, 0x1111111D), strict=True):
        emulator.reg_write(register, initial)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_PAGE + entry_offset, _STOP_ADDRESS, count=32)
    return (*tuple(emulator.reg_read(register) for register in _REGISTERS), bytes(emulator.mem_read(stack_start, 64)))


@pytest.mark.integration
def test_elf_arm32_a32_short_jump_patch_preserves_condition_and_state(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "short_jump_elf_arm32_a32")
    original_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        arch = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        function = _function(binary)
        address = int(function["addr"])
        code = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        before = tuple(
            _run(code, address - int(text["vaddr"]), value, flags)
            for value in (0x1234, 0x87654321)
            for flags in range(16)
        )
        mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
        result = mutation.apply(binary)
        records = [record.to_dict() for record in mutation.get_records()]
        updated_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        binary.save()
    updated_image = target.read_bytes()
    after = tuple(
        _run(updated_text, address - int(text["vaddr"]), value, flags)
        for value in (0x1234, 0x87654321)
        for flags in range(16)
    )
    changed = {i for i, (old, new) in enumerate(zip(original_image, updated_image, strict=True)) if old != new}
    patch_offset = int(text["paddr"]) + address - int(text["vaddr"])
    expect(arch == {"arch": "arm", "bits": 32, "endian": "little", "format": "ELF32", "machine": "ARM"}, arch)
    expect(mutation.get_support().supports("ELF", "arm"), mutation.get_support())
    expect(result["total_patched"] == 1 and len(records) == 1, result)
    expect(records[0]["original_bytes"] == (bytes.fromhex("0300000a") + _NOP * 2).hex(), records)
    expect(
        records[0]["mutated_bytes"] == bytes.fromhex("0100001a04f01fe5").hex() + (0x2014).to_bytes(4, "little").hex(),
        records,
    )
    expect(before == after, "A32 long-branch expansion changed flags, registers, stack, link register, or PC")
    original_patch = bytes.fromhex("0300000a") + _NOP * 2
    updated_patch = bytes.fromhex("0100001a04f01fe514200000")
    expect(
        changed
        == {
            patch_offset + index
            for index, (old, new) in enumerate(zip(original_patch, updated_patch, strict=True))
            if old != new
        },
        changed,
    )
    expect(len(original_image) == len(updated_image), "short-jump patch changed ELF layout")


@pytest.mark.integration
@pytest.mark.parametrize("unsafe", ("relocatable", "dynamic_segment", "relocation", "unwind_segment"))
def test_elf_arm32_unsafe_image_contract_is_rejected_without_writes(unsafe: str, tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "unsafe_elf_arm32_a32")
    image = bytearray(target.read_bytes())
    if unsafe == "relocatable":
        struct.pack_into("<H", image, 16, 1)
    elif unsafe == "relocation":
        section_offset = struct.unpack_from("<I", image, 32)[0]
        section_size = struct.unpack_from("<H", image, 46)[0]
        struct.pack_into("<I", image, section_offset + section_size + 4, 9)
    else:
        program_offset = struct.unpack_from("<I", image, 28)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 42)
        entries = [program_offset + i * program_size for i in range(program_count)]
        stack = next(entry for entry in entries if struct.unpack_from("<I", image, entry)[0] == _PT_GNU_STACK)
        struct.pack_into("<I", image, stack, 2 if unsafe == "dynamic_segment" else _PT_ARM_EXIDX)
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["total_patched"] == 0 and target.read_bytes() == before, (unsafe, result))


@pytest.mark.integration
def test_elf_arm32_non_nop_slack_is_rejected_without_writes(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "non_nop_elf_arm32_a32")
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        function = _function(binary)
        expect(binary.write_bytes(int(function["addr"]) + 4, bytes.fromhex("000080e2")))
        binary.save()
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["total_patched"] == 0 and target.read_bytes() == before, result)


@pytest.mark.integration
def test_elf_arm32_partial_write_is_restored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_fixture(tmp_path / "partial_elf_arm32_a32")
    with Binary(target, writable=True) as binary:
        _analyze(binary)
        function = _function(binary)
        address = int(function["addr"])
        write_bytes = binary.write_bytes
        failed = False

        def partial_write(location: int, data: bytes) -> bool:
            nonlocal failed
            old = binary.read_bytes(location, len(data))
            if location == address and data != old:
                failed = True
                expect(write_bytes(location, data[:4]))
                return False
            return write_bytes(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        before = target.read_bytes()
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(failed and result["total_patched"] == 0 and target.read_bytes() == before, result)


@pytest.mark.integration
def test_elf_arm32_probability_zero_is_full_image_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_fixture(tmp_path / "zero_probability_elf_arm32_a32")
    original_image = target.read_bytes()
    mutation = ShortJumpPatchingPass({"probability": 0.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        write_bytes = binary.write_bytes
        writes: list[tuple[int, bytes]] = []

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, result)
    expect(not mutation.get_records(), "probability=0 retained ELF ARM32 short-jump records")
    expect(not writes, f"probability=0 attempted binary writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete ELF ARM32 image")


@pytest.mark.integration
def test_elf_arm32_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "validator_rejection_elf_arm32_a32")
    original_image = target.read_bytes()
    mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation.apply(binary)
        binary.save()

    expect(validations, "ELF ARM32 short-jump patch did not reach validator rejection")
    expect(result["total_patched"] == 0, result)
    expect(not mutation.get_records(), "validator rejection retained ELF ARM32 short-jump records")
    expect(target.read_bytes() == original_image, "validator rejection changed the full ELF ARM32 image")


@pytest.mark.integration
def test_elf_arm32_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "validator_exception_elf_arm32_a32")
    original_image = target.read_bytes()
    mutation = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("injected ELF ARM32 validator failure")

    with Binary(target, writable=True) as binary:
        _analyze(binary)
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError, match="injected ELF ARM32 validator failure"):
            mutation.apply(binary)
        binary.save()

    expect(not mutation.get_records(), "validator exception rollback retained ELF ARM32 short-jump records")
    expect(target.read_bytes() == original_image, "validator exception changed the full ELF ARM32 image")
