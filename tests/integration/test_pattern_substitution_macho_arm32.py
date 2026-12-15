"""Bounded Mach-O ARM32 A32 evidence for a flag-neutral zero-move rewrite."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_pattern_substitution.o"
_FIXTURE_SHA256 = "e4fdbd4a0ed41cd25bd2f4662789e859183861f13f8a15205f4b4099cb859295"
_ENTRY_ADDRESS = 0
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


def _declare_fixture_function(binary: Binary, address: int) -> list[dict[str, Any]]:
    # Rizin does not discover a function from this minimal Mach-O object symbol.
    binary.r2.cmd(f"af @ {address}")
    binary._functions_cache = None
    return binary.get_functions()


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
def test_macho_arm32_a32_pattern_substitution_preserves_flags_and_execution(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        text_start = int(text["paddr"])
        text_address = int(text["vaddr"])
        text_end = text_start + int(text["size"])
        architecture = binary.get_arch_info()
        functions = _declare_fixture_function(binary, text_address)
        function = next(function for function in functions if int(function["addr"]) == _ENTRY_ADDRESS)
        code_before = binary.read_bytes(_ENTRY_ADDRESS, _FUNCTION_SIZE)
        original_observables = tuple(_emulate_a32(code_before, flags) for flags in _INITIAL_FLAGS)

        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        code_after = binary.read_bytes(_ENTRY_ADDRESS, _FUNCTION_SIZE)
        support = mutation_pass.get_support()
        binary.save()

    mutated_image = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    instruction_file_offset = text_start + _ENTRY_ADDRESS - text_address
    expected_offsets = {
        instruction_file_offset + index
        for index, (before, after) in enumerate(zip(_BEFORE, _AFTER, strict=True))
        if before != after
    }
    mutated_observables = tuple(_emulate_a32(code_after, flags) for flags in _INITIAL_FLAGS)

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        reopened_text = next(section for section in reopened.get_sections() if str(section["name"]).endswith("__text"))

    checks = {
        "pinned little-endian Mach-O ARMv7 fixture": architecture["format"] == "MACH0"
        and architecture["arch"] == "arm"
        and architecture["bits"] == _A32_ARCH_BITS
        and architecture["endian"] == "little"
        and architecture["machine"] == "v7",
        "one exact-width A32 zero-move rewrite": support.supports("Mach-O", "arm")
        and result["mutations_applied"] == result["functions_mutated"] == 1
        and function["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "mov r4, 0"
        and records[0]["mutated_disasm"] == "eor r4, r4, r4"
        and code_before[:_INSTRUCTION_SIZE_BYTES] == _BEFORE
        and code_after[:_INSTRUCTION_SIZE_BYTES] == _AFTER,
        "changed bytes stay inside __text": changed_offsets == expected_offsets
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "Unicorn registers, stack, link register, and NZCV match for all flag states": mutated_observables
        == original_observables
        and all(state[0] == _EXPECTED_RETURN_VALUE and state[1] == 0 for state in mutated_observables)
        and all(
            state[4] & _CPSR_FLAGS_MASK == flags
            for state, flags in zip(mutated_observables, _INITIAL_FLAGS, strict=True)
        ),
        "Mach-O object remains parseable with unchanged layout": len(mutated_image) == len(original_image)
        and reopened_architecture["format"] == "MACH0"
        and reopened_architecture["arch"] == "arm"
        and reopened_architecture["bits"] == _A32_ARCH_BITS
        and reopened_architecture["endian"] == "little"
        and int(reopened_text["size"]) == int(text["size"]),
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_flag_setting_a32_zero_move_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        functions = _declare_fixture_function(binary, int(text["vaddr"]))
        expect(len(functions) == 1 and int(functions[0]["size"]) == _FUNCTION_SIZE)
        candidate = binary.assemble("movs r4, #0", _ENTRY_ADDRESS)
        expect(len(candidate) == _INSTRUCTION_SIZE_BYTES)
        expect(binary.write_bytes(_ENTRY_ADDRESS, candidate))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        _declare_fixture_function(binary, int(text["vaddr"]))
        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_macho_arm32_a32_pattern_substitution_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        _declare_fixture_function(binary, int(text["vaddr"]))
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"probability-zero pass attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero pass changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_pattern_substitution_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[int] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        _declare_fixture_function(binary, int(text["vaddr"]))
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            if address == _ENTRY_ADDRESS and data == _AFTER:
                partial_writes.append(address)
                expect(real_write(address, data[:2]), "could not inject a partial A32 rewrite")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not reach a partial pattern-substitution write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_pattern_substitution_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        _declare_fixture_function(binary, int(text["vaddr"]))
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "pattern substitution did not reach the rejecting validator")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_pattern_substitution_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        _declare_fixture_function(binary, int(text["vaddr"]))
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: (_ for _ in ()).throw(RuntimeError("validator failed")),
            )
        )
        with pytest.raises(RuntimeError, match="validator failed"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained pattern-substitution records")
    expect(target.read_bytes() == original, "validator exception changed the complete Mach-O object")
