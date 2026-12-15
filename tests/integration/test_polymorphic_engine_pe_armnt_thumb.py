"""Bounded pattern-only PolymorphicEngine evidence for PE ARMNT Thumb."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_section_file_offset
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validation_rejection_restores_full_file,
)

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_pattern_substitution_thumb.exe"
_FIXTURE_SHA256 = "c7732e7d9a1c2e06d8ac333165c0c7974c3a2ec4672d38617132fc685cf13ea9"
_PE_ARMNT_MACHINE = 0x1C4
_THUMB_ARCH_BITS = 16
_IMAGE_BASE = 0x400000
_ENTRY_ADDRESS = 0x1000
_FUNCTION_SIZE = 16
_MUTATION_ADDRESS = _ENTRY_ADDRESS + 2
_INSTRUCTION_SIZE_BYTES = 4
_HALFWORD_SIZE = 2
_BEFORE = bytes.fromhex("4ff00004")
_AFTER = bytes.fromhex("84ea0404")
_INITIAL_FLAGS = (0x00000000, 0x10000000, 0x20000000, 0x30000000)
_EXPECTED_RETURN_VALUE = 45
_PAGE_SIZE = 0x1000
_STOP_ADDRESS = 0x2000
_ENGINE_CONFIG = {
    "seed": 20261206,
    "force_different": True,
    "max_iterations": 2,
    "enable_substitution": False,
    "enable_pattern_substitution": True,
    "enable_dead_code": False,
    "enable_reordering": False,
    "enable_flattening": False,
    "enable_virtualization": False,
    "enable_string_obfuscation": False,
    "enable_mobility": False,
    "enable_outlining": False,
}


def _emulate_thumb(code: bytes, flags: int, instruction_count: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_ENTRY_ADDRESS, _PAGE_SIZE)
    emulator.mem_write(_ENTRY_ADDRESS, code)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)
    emulator.reg_write(UC_ARM_REG_SP, _ENTRY_ADDRESS + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _STOP_ADDRESS | 1)
    emulator.emu_start(_ENTRY_ADDRESS | 1, _STOP_ADDRESS, count=instruction_count)
    return tuple(
        emulator.reg_read(register)
        for register in (UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR)
    )


@pytest.mark.integration
def test_pe_armnt_thumb_polymorphic_engine_pattern_profile_preserves_observables(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)
    if header_before is None:
        raise AssertionError("PE ARMNT fixture header could not be read")

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        entry = int(text["vaddr"])
        function = next(function for function in binary.get_functions() if int(function["addr"]) == entry)
        code_before = binary.read_bytes(entry, _FUNCTION_SIZE)
        original_observables = tuple(
            (_emulate_thumb(code_before, flags, 2), _emulate_thumb(code_before, flags, 7)) for flags in _INITIAL_FLAGS
        )

        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        code_after = binary.read_bytes(entry, _FUNCTION_SIZE)
        binary.save()

    mutated_image = target.read_bytes()
    changed_offsets = {
        index
        for index, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    instruction_file_offset = pe_section_file_offset(text, _MUTATION_ADDRESS, _IMAGE_BASE)
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_BEFORE, _AFTER, strict=True))
        if before != after
    }

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_code = reopened.read_bytes(entry, _FUNCTION_SIZE)
        reopened_function = next(function for function in reopened.get_functions() if int(function["addr"]) == entry)
    header_after = read_pe_header(target)

    mutated_observables = tuple(
        (_emulate_thumb(code_after, flags, 2), _emulate_thumb(code_after, flags, 7)) for flags in _INITIAL_FLAGS
    )
    checks = {
        "pinned PE ARMNT Thumb fixture": header_before is not None
        and header_before["machine"] == _PE_ARMNT_MACHINE
        and (architecture["format"], architecture["bits"]) == ("PE32", _THUMB_ARCH_BITS),
        "engine advertises only the bounded PE ARM profile": support.supports("PE", "arm"),
        "single exact-width non-flag-setting rewrite through engine": result["PatternSubstitution_count"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov.w r4, 0"
        and records[0]["mutated_disasm"] == "eor.w r4, r4, r4"
        and code_before[2:6] == _BEFORE
        and code_after[2:6] == _AFTER,
        "only candidate instruction bytes changed": changed_offsets == expected_offsets,
        "function, PE image layout, and headers preserved": function["size"]
        == reopened_function["size"]
        == _FUNCTION_SIZE
        and len(original_image) == len(mutated_image)
        and header_after == header_before,
        "mutated image remains PE32 ARMNT": reopened_architecture["format"] == "PE32"
        and reopened_architecture["bits"] == _THUMB_ARCH_BITS
        and header_after is not None
        and header_after["machine"] == _PE_ARMNT_MACHINE,
        "Thumb flags after rewrite and final execution observables match": mutated_observables == original_observables
        and all(state[1][0] == _EXPECTED_RETURN_VALUE and state[1][1] == 0 for state in mutated_observables),
        "saved bytes match reopened image": persisted_code == code_after,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_pe_armnt_thumb_polymorphic_engine_rejects_flag_setting_move_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        candidate = binary.assemble("movs r4, #0", _MUTATION_ADDRESS)
        if candidate is None:
            raise AssertionError("Thumb candidate instruction could not be assembled")
        nop = binary.assemble("nop", _MUTATION_ADDRESS + len(candidate))
        if nop is None:
            raise AssertionError("Thumb NOP instruction could not be assembled")
        expect(len(candidate) == len(nop) == _HALFWORD_SIZE)
        expect(binary.write_bytes(_MUTATION_ADDRESS, candidate + nop))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = PolymorphicEnginePass(_ENGINE_CONFIG)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(
        target.read_bytes() == before and result["mutations_applied"] == 0 and not records,
        {"result": result, "records": [record.to_dict() for record in records]},
    )


@pytest.mark.integration
def test_pe_armnt_thumb_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    assert_disabled_profile_is_full_file_noop(_FIXTURE, tmp_path, "aa")


@pytest.mark.integration
def test_pe_armnt_thumb_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    assert_partial_write_restores_full_file(_FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aa")


@pytest.mark.integration
def test_pe_armnt_thumb_polymorphic_engine_validation_rejection_restores_full_file(tmp_path: Path) -> None:
    assert_validation_rejection_restores_full_file(_FIXTURE, tmp_path, _ENGINE_CONFIG, "PatternSubstitution", "aa")
