"""Bounded Unicorn evidence for the ELF32 ARM A32 branch-over-return preview."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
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
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.base import MutationRollbackError
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_elf_arm32_a32.s"
_ELF_ARM32_BITS = 32
_THUMB_BITS = 16
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_PATCH_OFFSET = 0
_MIN_ROLLBACK_ATTEMPTS = 2
_ORIGINAL_BYTES = bytes.fromhex("00f020e300f020e3")
_PATCH_BYTES = bytes.fromhex("000000ea1eff2fe1")
_STOP_ADDRESS = _CODE_BASE + 0xFFC
_PT_GNU_STACK = 0x6474E551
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
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
)


def _build_elf_arm32(tmp_path: Path, *, thumb: bool = False) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF ARM32 A32 anti-disassembly fixture requires clang, ld.lld, and radare2")
    suffix = "thumb" if thumb else "a32"
    object_file = tmp_path / f"anti_disassembly_elf_arm32_{suffix}.o"
    binary = tmp_path / f"anti_disassembly_elf_arm32_{suffix}"
    source = _SOURCE
    if thumb:
        source = tmp_path / "anti_disassembly_elf_arm32_thumb.s"
        source.write_text(
            _SOURCE.read_text(encoding="utf-8").replace(".arm", ".thumb").replace("add r0, r0, #3", "adds r0, #3"),
            encoding="utf-8",
        )
    run_command([clang, "--target=armv7-linux-gnueabihf", "-c", source, "-o", object_file], check=True, text=True)
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "-z",
            "max-page-size=4096",
            "--image-base=0",
            "--entry=anti_disasm_a32_fixture",
            "-Ttext=0x2000",
            object_file,
            "-o",
            binary,
        ],
        check=True,
        text=True,
    )
    return binary


def _run(code: bytes, entry_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_BASE + entry_offset, _STOP_ADDRESS, count=32)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR),
        emulator.reg_read(UC_ARM_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


def _target(tmp_path: Path, name: str, *, thumb: bool = False) -> Path:
    target = tmp_path / name
    shutil.copyfile(_build_elf_arm32(tmp_path, thumb=thumb), target)
    return target


def _function(binary: Binary) -> dict[str, Any]:
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    return next(function for function in binary.get_functions() if function.get("addr") == int(text["vaddr"]))


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_preserves_full_state(tmp_path: Path) -> None:
    target = _target(tmp_path, "valid.elf")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = _function(binary)
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        function_offset = int(function["addr"]) - text_start
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        before = [
            _run(text_bytes, function_offset, value, flags)
            for value in (0, 1, 0x12345678, 0xFFFFFFFF)
            for flags in range(16)
        ]
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(text_start, int(text["size"]))
        binary.save()

    updated = target.read_bytes()
    changed = {offset for offset, (old, new) in enumerate(zip(original, updated, strict=True)) if old != new}
    after = [
        _run(updated_text, function_offset, value, flags)
        for value in (0, 1, 0x12345678, 0xFFFFFFFF)
        for flags in range(16)
    ]
    patch_file_offset = int(text["paddr"]) + function_offset + _PATCH_OFFSET
    expected_offsets = {
        patch_file_offset + index
        for index, (old, new) in enumerate(zip(_ORIGINAL_BYTES, _PATCH_BYTES, strict=True))
        if old != new
    }
    expect(
        architecture.get("format") == "ELF32"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ELF_ARM32_BITS
        and architecture.get("endian") == "little"
        and architecture.get("machine") == "ARM",
        architecture,
    )
    expect(result["total_injections"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == int(function["addr"]) + _PATCH_OFFSET)
    expect(records[0]["original_bytes"] == _ORIGINAL_BYTES.hex())
    expect(records[0]["mutated_bytes"] == _PATCH_BYTES.hex())
    expect(before == after, "the branch-over-decoy changed architectural state")
    expect([state[0][0] for state in after[::16]] == [3, 4, 0x1234567B, 2])
    expect(changed == expected_offsets, (changed, expected_offsets))
    expect(len(original) == len(updated))


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _target(tmp_path, "probability-zero.elf")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        expect(not mutation_pass.get_records())
        binary.save()
    expect(result["total_injections"] == 0 and target.read_bytes() == original)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_rejects_entry_into_second_nop_without_writes(tmp_path: Path) -> None:
    target = _target(tmp_path, "entry-inside-decoy.elf")
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _function(binary)
        entry_address = int(function["addr"]) + 4
    image = bytearray(target.read_bytes())
    struct.pack_into("<I", image, 24, entry_address)
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == before, "entry inside decoy was modified")


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_rejects_non_nops_without_writes(tmp_path: Path) -> None:
    target = _target(tmp_path, "non-nop.elf")
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _function(binary)
        expect(binary.write_bytes(int(function["addr"]) + 4, bytes.fromhex("031080e2")))
        binary.save()
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_rejects_interior_xref_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _target(tmp_path, "interior-xref.elf")
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _function(binary)
        real_cmdj = binary.r2.cmdj
        second_nop = int(function["addr"]) + 4

        def cmdj(command: str, *args: Any, **kwargs: Any) -> Any:
            if command.startswith("axtj @") and int(command.rsplit(" ", 1)[-1], 0) == second_nop:
                return [{"from": int(function["addr"]) + 8, "type": "CODE"}]
            return real_cmdj(command, *args, **kwargs)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj)
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0, result)
    expect(target.read_bytes() == before, "anti-disassembly overwrote an instruction with an incoming xref")


@pytest.mark.integration
@pytest.mark.parametrize("malformed_load", ("vaddr_overflow", "page_incongruence"))
def test_elf_arm32_a32_anti_disassembly_rejects_malformed_load_mapping_without_writes(
    malformed_load: str, tmp_path: Path
) -> None:
    target = _target(tmp_path, f"{malformed_load}.elf")
    image = bytearray(target.read_bytes())
    program_offset = int.from_bytes(image[28:32], "little")
    entry_size, count = struct.unpack_from("<HH", image, 42)
    load_header = next(
        program_offset + index * entry_size
        for index in range(count)
        if struct.unpack_from("<I", image, program_offset + index * entry_size)[0] == 1
    )
    if malformed_load == "vaddr_overflow":
        struct.pack_into("<I", image, load_header + 8, 0xFFFFF000)
        struct.pack_into("<I", image, load_header + 20, 0x2000)
        struct.pack_into("<I", image, load_header + 28, 1)
    else:
        struct.pack_into("<I", image, load_header + 8, 1)
        struct.pack_into("<I", image, load_header + 28, 0)
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_elf_arm32_thumb_anti_disassembly_is_not_treated_as_x86(tmp_path: Path) -> None:
    target = _target(tmp_path, "thumb.elf", thumb=True)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(architecture.get("arch") == "arm" and architecture.get("bits") == _THUMB_BITS, architecture)
    expect(result["total_injections"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
@pytest.mark.parametrize("unsupported_metadata", ("et_dyn", "pt_dynamic", "pt_interp", "relocation"))
def test_elf_arm32_a32_anti_disassembly_rejects_unsupported_loader_metadata_without_writes(
    unsupported_metadata: str, tmp_path: Path
) -> None:
    target = _target(tmp_path, f"{unsupported_metadata}.elf")
    image = bytearray(target.read_bytes())
    if unsupported_metadata == "et_dyn":
        image[16:18] = (3).to_bytes(2, "little")
    elif unsupported_metadata in {"pt_dynamic", "pt_interp"}:
        program_offset = int.from_bytes(image[28:32], "little")
        entry_size, count = struct.unpack_from("<HH", image, 42)
        header = next(
            program_offset + index * entry_size
            for index in range(count)
            if struct.unpack_from("<I", image, program_offset + index * entry_size)[0] == _PT_GNU_STACK
        )
        segment_type = 2 if unsupported_metadata == "pt_dynamic" else 3
        struct.pack_into("<I", image, header, segment_type)
    else:
        section_offset = int.from_bytes(image[32:36], "little")
        entry_size, count = struct.unpack_from("<HH", image, 46)
        section = next(
            section_offset + index * entry_size
            for index in range(1, count)
            if struct.unpack_from("<I", image, section_offset + index * entry_size + 4)[0] == 1
        )
        struct.pack_into("<I", image, section + 4, 9)  # SHT_REL
    target.write_bytes(image)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_restores_partial_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(tmp_path, "partial-write.elf")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _function(binary)
        patch_address = int(function["addr"]) + _PATCH_OFFSET
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if address == patch_address and not failed_once:
                failed_once = True
                expect(write_bytes(address, data[:4]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0 and target.read_bytes() == original)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_aborts_when_partial_write_cannot_be_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _target(tmp_path, "unrecoverable-partial-write.elf")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        patch_address = int(_function(binary)["addr"]) + _PATCH_OFFSET
        write_bytes = binary.write_bytes
        attempts = 0

        def partial_then_unrestorable(address: int, data: bytes) -> bool:
            nonlocal attempts
            if address == patch_address:
                attempts += 1
                if attempts == 1:
                    expect(write_bytes(address, data[:4]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_then_unrestorable)
        with pytest.raises(MutationRollbackError) as raised:
            AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        expect(raised.value.must_abort_pipeline is True, raised.value)
        expect(attempts >= _MIN_ROLLBACK_ATTEMPTS, attempts)
    # Binary.write_bytes edits the open image directly; restore this temporary
    # fixture explicitly after asserting the fatal signal to avoid leaking it.
    target.write_bytes(original)
    expect(target.read_bytes() == original)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_restores_validator_rejection(tmp_path: Path) -> None:
    target = _target(tmp_path, "validator.elf")
    original = target.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=lambda *_args: SimpleNamespace(passed=False),
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["total_injections"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original)


@pytest.mark.integration
def test_elf_arm32_a32_anti_disassembly_restores_validator_exception(tmp_path: Path) -> None:
    target = _target(tmp_path, "validator-exception.elf")
    original = target.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("synthetic validation failure")

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="synthetic validation failure"):
            mutation_pass.apply(binary)
        expect(not mutation_pass.get_records(), "failed validation left a mutation record")
        expect(binary.read_bytes(int(_function(binary)["addr"]), len(_ORIGINAL_BYTES)) == _ORIGINAL_BYTES)
        binary.save()
    expect(target.read_bytes() == original, "validator failure left modified bytes on disk")
