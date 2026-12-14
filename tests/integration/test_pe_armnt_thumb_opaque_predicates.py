"""Bounded PE32 ARMNT Thumb opaque-predicate evidence, verified with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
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
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva, pe_section_address, pe_section_file_offset, pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_opaque_predicates_thumb.exe"
_FIXTURE_SHA256 = "0c206b0ea27c1e19af63e5ad60b0a81ad3d6b76c8e121cc0c352e236d99355d0"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x500000
_ENTRY_RVA = 0x1000
_PREDICATE_RVA = 0x1012
_ORIGINAL_PREDICATE = bytes.fromhex("00bf00bf00bf")
_MUTATED_PREDICATE = bytes.fromhex("01d000d1e446")
_MACHINE_ARMNT = 0x1C4
_THUMB_BITS = 16
_BASIC_BLOCK_COUNT = 3
_ZERO_BRANCH_RESULT = 5
_NONZERO_BRANCH_RESULT = 3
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
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _emulate(image: bytes, sections: list[dict[str, Any]], r0: int, nzcv: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") != ".text":
            continue
        file_offset = int(section["paddr"])
        address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
        size = int(section["size"])
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    # Set Thumb/user mode before loading banked registers.
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    initial_sp = _STACK_BASE + 0x8000
    emulator.reg_write(UC_ARM_REG_SP, initial_sp)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, count=128)
    return tuple(emulator.reg_read(register) for register in _REGISTERS)


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_preserves_emulated_observables(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARMNT Thumb fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        expect(any(pe_rva(int(function["addr"]), _IMAGE_BASE) == _ENTRY_RVA for function in binary.get_functions()))
        text_start = int(text["vaddr"])
        text_rva = pe_rva(text_start, _IMAGE_BASE)
        text_size = int(text["size"])
        text_file_start = int(text["paddr"])
        original_text = binary.read_bytes(pe_section_address(text, text_start, _IMAGE_BASE), text_size)
        inputs = (0, 1, 0x12345678, 0xFFFFFFFF)
        states_before = {(r0, nzcv): _emulate(source, sections, r0, nzcv) for r0 in inputs for nzcv in range(16)}

        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(pe_section_address(text, text_start, _IMAGE_BASE), text_size)
        states_after = {
            (r0, nzcv): _emulate(
                source[:text_file_start] + mutated_text + source[text_file_start + text_size :],
                sections,
                r0,
                nzcv,
            )
            for r0 in inputs
            for nzcv in range(16)
        }
        support = mutation_pass.get_support()
        binary.save()

    final = target.read_bytes()
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(source, final, strict=True)) if before != after
    }
    predicate_file_start = pe_section_file_offset(text, _PREDICATE_RVA, _IMAGE_BASE)
    expected_changed_offsets = {
        predicate_file_start + index
        for index, (before, after) in enumerate(zip(_ORIGINAL_PREDICATE, _MUTATED_PREDICATE, strict=True))
        if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        mutated_disassembly = reopened.r2.cmdj(f"pdj 3 @ {pe_section_address(text, _PREDICATE_RVA, _IMAGE_BASE)}")

    checks = {
        "pinned PE32 ARMNT Thumb fixture": hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256
        and header_before is not None
        and header_before["machine"] == _MACHINE_ARMNT
        and architecture.get("format") == "PE32"
        and architecture.get("bits") == _THUMB_BITS
        and architecture.get("endian") == "little",
        "one real six-byte in-place mutation": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and pe_rva(records[0]["start_address"], _IMAGE_BASE) == _PREDICATE_RVA
        and records[0]["original_bytes"] == _ORIGINAL_PREDICATE.hex()
        and records[0]["mutated_bytes"] == _MUTATED_PREDICATE.hex()
        and records[0]["metadata"]["architecture_mode"] == "Thumb"
        and records[0]["metadata"]["predicate_type"] == "always_true",
        "BEQ and BNE converge on the following instruction and MOV does not set flags": [
            item["disasm"] for item in mutated_disassembly
        ]
        == [
            f"beq {pe_section_address(text, 0x1018, _IMAGE_BASE):#x}",
            f"bne {pe_section_address(text, 0x1018, _IMAGE_BASE):#x}",
            "mov ip, ip",
        ],
        "only changed bytes are within the selected six-byte prefix": changed_offsets == expected_changed_offsets,
        "R0-R12, SP, LR, CPSR, and PC match for four inputs and all incoming NZCV values": states_before
        == states_after,
        "test inputs exercise distinct original branch outcomes": states_before[(0, 0)][0] == _ZERO_BRANCH_RESULT
        and states_before[(1, 0)][0] == _NONZERO_BRANCH_RESULT,
        "PE size, header, and ARMNT identity remain stable": len(source) == len(final)
        and read_pe_header(target) == header_before
        and reopened_architecture.get("format") == "PE32"
        and reopened_architecture.get("bits") == _THUMB_BITS
        and read_pe_header(target)["machine"] == _MACHINE_ARMNT,
        "the support declaration exposes the target PE ARM cell": support.supports("PE", "arm"),
        "the selected candidate started with three unrelocated two-byte NOPs": original_text[
            _PREDICATE_RVA - text_rva : _PREDICATE_RVA - text_rva + len(_ORIGINAL_PREDICATE)
        ]
        == _ORIGINAL_PREDICATE
        and len(mutated_disassembly) == _BASIC_BLOCK_COUNT
        and all(item.get("reloc") is False for item in mutated_disassembly),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_rejects_non_nop_prefix_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        # A Thumb MOVS halfword at the candidate entry is unsupported; keep this
        # edited image as the byte-for-byte baseline for the pass.
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        expect(
            binary.write_bytes(
                pe_section_address(text, _PREDICATE_RVA, _IMAGE_BASE),
                bytes.fromhex("0720") + _ORIGINAL_PREDICATE[2:],
            )
        )
        binary.save()

    unsupported_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == unsupported_image,
        {"result": result, "records": mutation_pass.get_records()},
    )


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained PE ARMNT predicate records")
    expect(target.read_bytes() == before, "probability-zero run changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    injected = False

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261207})
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal injected
            if not injected:
                expect(data == _MUTATED_PREDICATE, f"unexpected predicate write: {data.hex()}")
                injected = True
                expect(original_write(address, data[:2]), "could not inject partial predicate write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "PE ARMNT predicate did not reach the partial-write injection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARMNT predicate records")
    expect(target.read_bytes() == before, "partial-write rollback changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the PE ARMNT predicate")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARMNT predicate records")
    expect(target.read_bytes() == before, "validator rejection changed the complete PE ARMNT image")


@pytest.mark.integration
def test_pe_armnt_thumb_opaque_predicate_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def raise_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        raise RuntimeError("injected PE ARMNT validation error")

    mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation,
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="injected PE ARMNT validation error"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not raise for the PE ARMNT predicate")
    expect(not mutation_pass.get_records(), "validator exception retained PE ARMNT predicate records")
    expect(target.read_bytes() == before, "validator exception changed the complete PE ARMNT image")


def test_thumb_conditional_branch_encoder_checks_condition_alignment_and_range() -> None:
    expect(OpaquePredicatePass._thumb_conditional_branch(0x1018, 0x1012, condition=0) == bytes.fromhex("01d0"))
    expect(OpaquePredicatePass._thumb_conditional_branch(0x1018, 0x1014, condition=1) == bytes.fromhex("00d1"))
    expect(OpaquePredicatePass._thumb_conditional_branch(0x1018, 0x1013, condition=0) is None)
    expect(OpaquePredicatePass._thumb_conditional_branch(0x1018, 0x1012, condition=0xE) is None)
    expect(OpaquePredicatePass._thumb_conditional_branch(0x1012 + 260, 0x1012, condition=0) is None)


def test_pe_armnt_thumb_candidate_with_relocation_is_rejected() -> None:
    class _RelocatedCandidate:
        class _Rizin:
            @staticmethod
            def cmdj(command: str) -> list[dict[str, Any]]:
                if command.startswith("pdj "):
                    return [
                        {
                            "offset": _PREDICATE_RVA + (index * 2),
                            "size": 2,
                            "disasm": "nop",
                            "reloc": index == 1,
                        }
                        for index in range(3)
                    ]
                return []

        r2 = _Rizin()

        @staticmethod
        def get_sections() -> list[dict[str, Any]]:
            return [{"name": ".text", "vaddr": 0x1000, "size": 0x200, "perm": "-r-x"}]

        @staticmethod
        def read_bytes(address: int, size: int) -> bytes:
            expect(address == _PREDICATE_RVA and size == len(_ORIGINAL_PREDICATE))
            return _ORIGINAL_PREDICATE

    candidate = {"addr": 0x1012, "size": 12}
    expect(OpaquePredicatePass._safe_pe_armnt_thumb_predicate_blocks(_RelocatedCandidate(), [candidate]) == [])
