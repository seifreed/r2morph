"""Bounded ELF ARM32 A32 evidence for a flag-neutral zero-move rewrite."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pattern_substitution_elf_arm32.o"
_FIXTURE_SHA256 = "634c9a680d89b31985192107c63456427970bf35f2d655c3e950b5127b664a29"
_FUNCTION_SIZE = 16
_A32_ARCH_BITS = 32
_INSTRUCTION_SIZE_BYTES = 4
_BEFORE = bytes.fromhex("0040a0e3")
_AFTER = bytes.fromhex("044024e0")
_CODE_ADDRESS = 0x1000
_STOP_ADDRESS = 0x2000
_PAGE_SIZE = 0x1000
_INITIAL_FLAGS = tuple(value << 28 for value in range(16))
_CPSR_FLAGS_MASK = 0xF0000000
_EXPECTED_RETURN_VALUE = 45


def _emulate_a32(code: bytes, flags: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_ADDRESS, 2 * _PAGE_SIZE)
    emulator.mem_write(_CODE_ADDRESS, code)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _CODE_ADDRESS + _PAGE_SIZE)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS)
    emulator.emu_start(_CODE_ADDRESS, _STOP_ADDRESS, count=16)
    return tuple(
        emulator.reg_read(register)
        for register in (UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR)
    )


@pytest.mark.integration
def test_elf_arm32_a32_pattern_substitution_preserves_flags_and_execution(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        text_start = int(text["paddr"])
        text_address = int(text["vaddr"])
        text_end = text_start + int(text["size"])
        architecture = binary.get_arch_info()
        function = next(
            function for function in binary.get_functions() if function["name"].endswith("pattern_substitution_fixture")
        )
        code_before = binary.read_bytes(function["addr"], _FUNCTION_SIZE)
        original_observables = tuple(_emulate_a32(code_before, flags) for flags in _INITIAL_FLAGS)

        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        code_after = binary.read_bytes(function["addr"], _FUNCTION_SIZE)
        support = mutation_pass.get_support()
        binary.save()

    mutated_image = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    instruction_file_offset = text_start + int(function["addr"]) - text_address
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_BEFORE, _AFTER, strict=True))
        if before != after
    }
    mutated_observables = tuple(_emulate_a32(code_after, flags) for flags in _INITIAL_FLAGS)

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        reopened_text = next(section for section in reopened.get_sections() if section["name"] == ".text")

    checks = {
        "pinned little-endian ELF32 ARM A32 fixture": architecture["format"] == "ELF32"
        and architecture["arch"] == "arm"
        and architecture["endian"] == "little"
        and architecture["machine"] == "ARM"
        and function["bits"] == _A32_ARCH_BITS,
        "one exact-width A32 zero-move rewrite": support.supports("ELF", "arm")
        and result["mutations_applied"] == result["functions_mutated"] == 1
        and function["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "mov r4, 0"
        and records[0]["mutated_disasm"] == "eor r4, r4, r4"
        and code_before[:_INSTRUCTION_SIZE_BYTES] == _BEFORE
        and code_after[:_INSTRUCTION_SIZE_BYTES] == _AFTER,
        "changed bytes stay inside .text": changed_offsets == expected_offsets
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "Unicorn registers, stack, link register, and NZCV match for all flag states": mutated_observables
        == original_observables
        and all(state[0] == _EXPECTED_RETURN_VALUE and state[1] == 0 for state in mutated_observables)
        and all(
            state[4] & _CPSR_FLAGS_MASK == flags
            for state, flags in zip(mutated_observables, _INITIAL_FLAGS, strict=True)
        ),
        "ELF object remains parseable with unchanged layout": len(mutated_image) == len(original_image)
        and reopened_architecture["format"] == "ELF32"
        and reopened_architecture["arch"] == "arm"
        and reopened_architecture["endian"] == "little"
        and reopened_architecture["machine"] == "ARM"
        and int(reopened_text["size"]) == int(text["size"]),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_flag_setting_elf_a32_zero_move_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = next(
            function for function in binary.get_functions() if function["name"].endswith("pattern_substitution_fixture")
        )
        candidate = binary.assemble("movs r4, #0", function["addr"])
        expect(len(candidate) == _INSTRUCTION_SIZE_BYTES)
        expect(binary.write_bytes(function["addr"], candidate))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_elf_arm32_pattern_substitution_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    monkeypatch.setattr("r2morph.mutations.pattern_substitution.random.random", lambda: 0.0)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "zero probability emitted a PatternSubstitution record")
    expect(target.read_bytes() == original_image, "zero probability changed the complete ELF object")


@pytest.mark.integration
def test_elf_arm32_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_write_seen = False
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        function = next(
            function for function in binary.get_functions() if function["name"].endswith("pattern_substitution_fixture")
        )
        function_address = int(function["addr"])
        original_instruction = binary.read_bytes(function_address, _INSTRUCTION_SIZE_BYTES)
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if address == function_address and data != original_instruction and not partial_write_seen:
                partial_write_seen = True
                expect(write_bytes(address, data[:1]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "the fixture did not reach its target instruction write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial write left the ELF object modified")
