"""Bounded Unicorn evidence for the ELF AArch64 branch-over-RET preview."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_elf_arm64.s"
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_AARCH64_BITS = 64
_PATCH_OFFSET = 4
_ORIGINAL_BYTES = bytes.fromhex("1f2003d51f2003d5")
_PATCH_BYTES = bytes.fromhex("02000014c0035fd6")


def _build_elf_arm64(tmp_path: Path) -> Path:
    clang, linker, r2 = shutil.which("clang"), shutil.which("ld.lld"), shutil.which("r2")
    if clang is None or linker is None or r2 is None:
        pytest.skip("ELF AArch64 anti-disassembly fixture requires clang, ld.lld, and radare2")
    object_file = tmp_path / "anti_disassembly_elf_arm64.o"
    binary = tmp_path / "anti_disassembly_elf_arm64"
    run_command(
        [clang, "--target=aarch64-linux-gnu", "-c", _SOURCE, "-o", object_file],
        check=True,
        text=True,
    )
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "anti_disasm_entry", object_file, "-o", binary],
        check=True,
        text=True,
    )
    return binary


def _run(code: bytes, entry_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    code_map_size = ((len(code) + 0xFFF) // 0x1000 + 1) * 0x1000
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    stop = _CODE_BASE + code_map_size - 4
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x11)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.emu_start(_CODE_BASE + entry_offset, stop, count=32)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_elf_arm64_anti_disassembly_preserves_full_state(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    original = source.read_bytes()
    expect(_SOURCE.is_file())
    target = tmp_path / "protected.elf"
    shutil.copyfile(source, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        arch_info = binary.get_arch_info()
        functions = binary.get_functions()
        function = functions[0]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        function_offset = int(function["addr"]) - text_start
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
    file_patch_start = int(text["paddr"]) + int(function["addr"]) + _PATCH_OFFSET - text_start
    expect(
        arch_info.get("format") in {"ELF", "ELF64"}
        and arch_info.get("arch") in {"arm", "arm64", "aarch64"}
        and arch_info.get("bits") == _AARCH64_BITS
        and arch_info.get("endian") == "little",
        arch_info,
    )
    expect(result["total_injections"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == int(function["addr"]) + _PATCH_OFFSET)
    expect(records[0]["original_bytes"] == _ORIGINAL_BYTES.hex())
    expect(records[0]["mutated_bytes"] == _PATCH_BYTES.hex())
    expect(before == after, "the branch-over-decoy changed architectural state")
    expect([state[0][0] for state in after[::16]] == [3, 4, 0x1234567B, 0x100000002])
    expect(changed == set(range(file_patch_start, file_patch_start + len(_PATCH_BYTES))))
    expect(len(original) == len(updated))


@pytest.mark.integration
def test_elf_arm64_anti_disassembly_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "probability-zero.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, result)
    expect(target.read_bytes() == original, "probability=0 changed the complete ELF AArch64 image")


@pytest.mark.integration
def test_elf_arm64_anti_disassembly_rejects_non_nop_bytes_without_writes(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "unsupported.elf"
    shutil.copyfile(source, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        expect(binary.write_bytes(int(function["addr"]) + _PATCH_OFFSET + 4, bytes.fromhex("400080d2")))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4}).apply(binary)
        binary.save()
    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "unsupported instructions were modified")


@pytest.mark.integration
def test_elf_arm64_anti_disassembly_rejects_xref_into_decoy_without_writes(tmp_path: Path) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "referenced.elf"
    shutil.copyfile(source, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
        entry = int(function["addr"])
        decoy_ret = entry + _PATCH_OFFSET + 4
        binary.r2.cmd(f"s {entry}; ax {decoy_ret}")
        expect(binary.r2.cmdj(f"axtj @ {decoy_ret}"), "fixture must expose a reference to the decoy")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "max_functions": 1, "seed": 4}).apply(
            binary
        )
        binary.save()
    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "a referenced decoy was modified")


@pytest.mark.integration
def test_elf_arm64_anti_disassembly_restores_partial_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "partial-write.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = binary.get_functions()[0]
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
def test_elf_arm64_anti_disassembly_restores_validator_rejection_without_checkpoint(
    tmp_path: Path,
) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "validator-rejection.elf"
    shutil.copyfile(source, target)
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
def test_elf_arm64_anti_disassembly_restores_validator_exception_without_checkpoint(
    tmp_path: Path,
) -> None:
    source = _build_elf_arm64(tmp_path)
    target = tmp_path / "validator-exception.elf"
    shutil.copyfile(source, target)
    original = target.read_bytes()

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("validator failed")

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="validator failed"):
            mutation_pass.apply(binary)
        binary.save()
    expect(not mutation_pass.get_records())
    expect(target.read_bytes() == original)
