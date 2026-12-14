"""Bounded PE ARMNT Thumb evidence for a non-flag-setting zero move rewrite."""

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
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_pattern_substitution_thumb.exe"
_FIXTURE_SHA256 = "c7732e7d9a1c2e06d8ac333165c0c7974c3a2ec4672d38617132fc685cf13ea9"
_PE_ARMNT_MACHINE = 0x1C4
_THUMB_ARCH_BITS = 16
_ENTRY_ADDRESS = 0x1000
_FUNCTION_SIZE = 16
_MUTATION_ADDRESS = _ENTRY_ADDRESS + 2
_INSTRUCTION_SIZE_BYTES = 4
_BEFORE = bytes.fromhex("4ff00004")
_AFTER = bytes.fromhex("84ea0404")
_INITIAL_FLAGS = (0x00000000, 0x10000000, 0x20000000, 0x30000000)
_EXPECTED_RETURN_VALUE = 45
_EXPECTED_HALFWORD_SIZE = 2
_PAGE_SIZE = 0x1000
_STOP_ADDRESS = 0x2000


def _emulate_thumb(code: bytes, flags: int, instruction_count: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(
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


def _entry_observables(path: Path) -> tuple[tuple[tuple[int, ...], tuple[int, ...]], ...]:
    with Binary(path) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        code = binary.read_bytes(int(text["vaddr"]), _FUNCTION_SIZE)
    return tuple((_emulate_thumb(code, flags, 2), _emulate_thumb(code, flags, 7)) for flags in _INITIAL_FLAGS)


@pytest.mark.integration
def test_pe_armnt_thumb_pattern_substitution_preserves_flags_and_execution(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)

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
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        code_after = binary.read_bytes(entry, _FUNCTION_SIZE)

    mutated_image = target.read_bytes()
    changed_offsets = {
        index
        for index, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    instruction_file_offset = int(text["paddr"]) + _MUTATION_ADDRESS - _ENTRY_ADDRESS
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

    mutated_observables = tuple(
        (_emulate_thumb(code_after, flags, 2), _emulate_thumb(code_after, flags, 7)) for flags in _INITIAL_FLAGS
    )
    checks = {
        "pinned PE ARMNT Thumb fixture": header_before is not None
        and header_before["machine"] == _PE_ARMNT_MACHINE
        and (architecture["format"], architecture["bits"]) == ("PE32", _THUMB_ARCH_BITS),
        "single exact-width non-flag-setting rewrite": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov.w r4, 0"
        and records[0]["mutated_disasm"] == "eor.w r4, r4, r4"
        and code_before[2:6] == _BEFORE
        and code_after[2:6] == _AFTER,
        "only the candidate instruction bytes changed": changed_offsets == expected_offsets,
        "function, PE image layout, and headers preserved": function["size"]
        == reopened_function["size"]
        == _FUNCTION_SIZE
        and len(original_image) == len(mutated_image)
        and read_pe_header(target) == header_before,
        "mutated image remains PE32 ARMNT": reopened_architecture["format"] == "PE32"
        and reopened_architecture["bits"] == _THUMB_ARCH_BITS
        and read_pe_header(target)["machine"] == _PE_ARMNT_MACHINE,
        "Thumb flags after rewrite and final execution observables match": mutated_observables == original_observables
        and all(state[1][0] == _EXPECTED_RETURN_VALUE and state[1][1] == 0 for state in mutated_observables),
        "saved bytes match the reopened image": persisted_code == code_after,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_flag_setting_thumb_zero_move_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        candidate = binary.assemble("movs r4, #0", _MUTATION_ADDRESS)
        nop = binary.assemble("nop", _MUTATION_ADDRESS + len(candidate))
        expect(len(candidate) == len(nop) == _EXPECTED_HALFWORD_SIZE)
        expect(binary.write_bytes(_MUTATION_ADDRESS, candidate + nop))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
def test_pe_armnt_thumb_pattern_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)
    observables_before = _entry_observables(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARMNT PatternSubstitution: {result!r}")
    expect(not records, "probability=0 retained PE ARMNT PatternSubstitution records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARMNT image")
    expect(read_pe_header(target) == header_before, "probability=0 changed PE ARMNT headers")
    expect(_entry_observables(target) == observables_before, "probability=0 changed Thumb execution observables")


@pytest.mark.integration
def test_pe_armnt_thumb_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)
    observables_before = _entry_observables(target)
    attempted: list[tuple[int, int]] = []
    partial_original: bytes | None = None

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_original
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not attempted:
                attempted.append((address, len(data)))
                partial_original = current
                expect(len(data) > 1, "fixture did not reach a multi-byte Thumb rewrite")
                expect(real_write_bytes(address, data[:1]), "could not inject the partial Thumb write")
                return False
            if (address, len(data)) == attempted[0] and data == partial_original:
                return real_write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(attempted, "PE ARMNT PatternSubstitution did not attempt a partial write")
    expect(result["mutations_applied"] == 0, f"partial PE ARMNT mutation was counted: {result!r}")
    expect(not records, "partial PE ARMNT PatternSubstitution retained records")
    expect(target.read_bytes() == original_image, "partial PE ARMNT mutation changed the full image")
    expect(read_pe_header(target) == header_before, "partial PE ARMNT mutation changed PE headers")
    expect(_entry_observables(target) == observables_before, "partial-write rollback changed Thumb execution")


@pytest.mark.integration
def test_pe_armnt_thumb_pattern_substitution_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    source = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, source)
    header_before = read_pe_header(source)
    observables_before = _entry_observables(source)
    session = MorphSession(tmp_path / "pe-armnt-thumb-pattern-substitution-validation-rollback")
    working_path = session.start(source)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261206})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(validation_calls, "PE ARMNT PatternSubstitution did not reach validation")
    expect(result["mutations_applied"] == 0, f"rejected PE ARMNT mutation was counted: {result!r}")
    expect(not records, "validation rejection retained PE ARMNT PatternSubstitution records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full PE ARMNT image")
    expect(read_pe_header(working_path) == header_before, "validation rejection changed PE ARMNT headers")
    expect(_entry_observables(working_path) == observables_before, "validation rejection changed Thumb execution")
    expect(session.cleanup(), "PE ARMNT PatternSubstitution rollback session cleanup failed")
