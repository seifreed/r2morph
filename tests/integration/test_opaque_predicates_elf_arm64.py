"""Bounded Unicorn evidence for inline ELF AArch64 opaque predicates."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SOURCE = r""".section .text,"ax",%progbits
.global _start
.type _start,%function
_start:
    mov x0, #3
    bl target
    mov x8, #93
    svc #0
.size _start, .-_start

.global target
.type target,%function
target:
    cbz x0, .Lzero
    .rept 6
    nop
    .endr
    add x0, x0, #1
    ret
.Lzero:
    .rept 6
    nop
    .endr
    sub x0, x0, #1
    ret
.size target, .-target
"""
_PAGE_SIZE = 0x1000
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_PREDICATE_INSTRUCTION_COUNT = 6
_PREDICATE_BYTES = bytes.fromhex("1f2003d5") * _PREDICATE_INSTRUCTION_COUNT


def _build_elf_arm64(tmp_path: Path) -> Path:
    source = tmp_path / "opaque_predicates_arm64.s"
    object_file = tmp_path / "opaque_predicates_arm64.o"
    binary = tmp_path / "opaque_predicates_arm64.elf"
    source.write_text(_SOURCE, encoding="ascii")
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("ELF AArch64 opaque-predicate fixture requires clang and ld.lld")
    run_command([clang, "--target=aarch64-linux-gnu", "-c", source, "-o", object_file], check=True, text=True)
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", object_file, "-o", binary],
        check=True,
        text=True,
    )
    return binary


def _run_function(code: bytes, entry_offset: int, x0: int) -> tuple[Any, ...]:
    code_map_size = ((len(code) + _PAGE_SIZE - 1) // _PAGE_SIZE + 1) * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE, UC_PROT_ALL)
    stop = _CODE_BASE + code_map_size - 4
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x11)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, x0)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + _PAGE_SIZE - 16)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_CODE_BASE + entry_offset, stop, count=256)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
    )


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_preserves_emulated_state_and_bounds_writes(tmp_path: Path) -> None:
    target = _build_elf_arm64(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        functions = {str(function["name"]): function for function in binary.get_functions()}
        function = functions["sym.target"]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        before = [_run_function(text_bytes, int(function["addr"]) - text_start, value) for value in (0, 1, 0x12345678)]

        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 7})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(text_start, int(text["size"]))
        support = mutation_pass.get_support()
        binary.save()

    updated = target.read_bytes()
    changed = {offset for offset, (old, new) in enumerate(zip(original, updated, strict=True)) if old != new}
    file_patch_start = int(text["paddr"]) + int(records[0]["start_address"]) - text_start if records else -1
    after = [_run_function(updated_text, int(function["addr"]) - text_start, value) for value in (0, 1, 0x12345678)]
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    expect(
        architecture["format"] == "ELF64" and architecture["bits"] == _ARM64_BITS and architecture["endian"] == "little"
    )
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0]["original_bytes"] == _PREDICATE_BYTES.hex())
    expect(len(bytes.fromhex(records[0]["mutated_bytes"])) == len(_PREDICATE_BYTES))
    expect(before == after, "the inline predicate changed AArch64 architectural state")
    expect(changed and changed.issubset(set(range(file_patch_start, file_patch_start + len(_PREDICATE_BYTES)))))
    expect(support.supports("ELF", "arm64"))
    expect(reopened_architecture["format"] == "ELF64" and len(original) == len(updated))


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_rejects_non_nop_sequences_without_writes(tmp_path: Path) -> None:
    target = _build_elf_arm64(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function["name"] == "sym.target")
        block_addresses = [block["addr"] for block in binary.r2.cmdj(f"afbj @ {function['addr']}") or []]
        for address in block_addresses:
            if binary.read_bytes(address, len(_PREDICATE_BYTES)) == _PREDICATE_BYTES:
                replacement = binary.assemble("mov x0, #7", address)
                expect(
                    len(replacement) == _ARM64_INSTRUCTION_SIZE_BYTES
                    and binary.write_bytes(address, replacement * _PREDICATE_INSTRUCTION_COUNT)
                )
        binary.save()
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 7})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == before)


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_rejects_interior_xrefs_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_elf_arm64(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function["name"] == "sym.target")
        blocks = binary.r2.cmdj(f"afbj @ {function['addr']}") or []
        candidates = OpaquePredicatePass._safe_elf_arm64_predicate_blocks(binary, blocks)
        expect(candidates, "the fixture must expose a six-NOP candidate block")
        interior_targets = {
            address + offset
            for address in candidates
            for offset in range(_ARM64_INSTRUCTION_SIZE_BYTES, len(_PREDICATE_BYTES), _ARM64_INSTRUCTION_SIZE_BYTES)
        }
        cmdj = binary.r2.cmdj

        def add_interior_xref(command: str) -> Any:
            if command.startswith("axtj @ ") and int(command.removeprefix("axtj @ ")) in interior_targets:
                return [{"from": 0}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", add_interior_xref)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 7})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original, "an interior branch target must prevent mutation")


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_probability_zero_is_byte_identical(tmp_path: Path) -> None:
    target = _build_elf_arm64(tmp_path)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function["name"] == "sym.target")
        blocks = binary.r2.cmdj(f"afbj @ {function['addr']}") or []
        expect(
            OpaquePredicatePass._safe_elf_arm64_predicate_blocks(binary, blocks),
            "the fixture must expose a six-NOP candidate for the no-op check",
        )
        mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 7})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original, "zero probability must leave the entire ELF image unchanged")


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = _build_elf_arm64(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 7})
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original, "validation rejection must restore the full ELF image")


@pytest.mark.integration
def test_elf_arm64_opaque_predicate_restores_partial_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_elf_arm64(tmp_path)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if len(data) == len(_PREDICATE_BYTES) and data != _PREDICATE_BYTES and not failed_once:
                failed_once = True
                expect(write_bytes(address, data[:8]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 7})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_once and result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(target.read_bytes() == original, "a rejected partial write modified the ELF file")
