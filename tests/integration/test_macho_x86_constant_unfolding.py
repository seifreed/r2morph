"""Bounded structural and emulated evidence for Mach-O i386 constant unfolding."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_constant_unfolding.o"
_FIXTURE_SHA256 = "c954a48666bf2fc9e5a7cccd26c43201e2944fc1944f073ce373f2462dc945da"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_FUNCTION_SIZE = 17
_UNFOLDED_INSTRUCTION_OFFSET = 3
_FLAGS_CONSUMER_OFFSET = 8
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_EBP = 0x12345678
_INITIAL_ESP_OFFSET = 0x800
_RETURN_VALUE = 42
_EXPECTED_SIZE_DELTA = -3
_ORIGINAL_INSTRUCTION = bytes.fromhex("b900000000")
_UNFOLDED_INSTRUCTION = bytes.fromhex("29c9909090")
_INITIAL_REGISTER_STATES = (
    (0xA5A5A5A5, _INITIAL_EBP, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE),
    (0, 0, 1, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF),
    (0xFFFFFFFF, 0xFFFFFFFF, 0x12345678, 0, 0, 0xFFFFFFFF),
    (0x13579BDF, 0x2468ACE0, 0xDEADBEEF, 0xFEEDFACE, 0xCAFEBABE, 0x0BADF00D),
)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    functions = binary.get_functions()
    expect(len(functions) == 1, f"expected one Mach-O i386 fixture function, got {functions!r}")
    return text, functions[0]


def _new_pass(probability: float = 1.0) -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": probability,
            "max_unfolds_per_function": 2,
            "max_sequence_length": 10,
            "size_limit": 3.0,
            "seed": 0,
        }
    )


def _pin_zero_candidate(
    mutation_pass: ConstantUnfoldingPass,
    binary: Binary,
    function: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    selected = mutation_pass._select_candidates(binary, [function])
    expect(len(selected) == 1, f"fixture did not expose one constant-unfolding candidate: {selected!r}")
    candidates = [insn for insn in selected[0][1] if insn.get("disasm", "").lower() == "mov ecx, 0"]
    expect(len(candidates) == 1, f"fixture did not expose its zero move: {candidates!r}")
    candidate = dict(candidates[0])
    monkeypatch.setattr(mutation_pass, "_select_candidates", lambda _binary, _functions: [(function, [candidate])])
    return candidate


def _execute_function_body(code: bytes, initial_registers: tuple[int, ...] | None = None) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    stack_before = bytes((index * 31 + 9) & 0xFF for index in range(0x1000))
    emulator.mem_write(_STACK_BASE, stack_before)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    eax, ebp, ebx, ecx, edi, esi = initial_registers or (
        0xA5A5A5A5,
        _INITIAL_EBP,
        0xBBBBBBBB,
        0xCCCCCCCC,
        0xDDDDDDDD,
        0xEEEEEEEE,
    )
    emulator.reg_write(UC_X86_REG_EAX, eax)
    emulator.reg_write(UC_X86_REG_EBP, ebp)
    emulator.reg_write(UC_X86_REG_EBX, ebx)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_EDI, edi)
    emulator.reg_write(UC_X86_REG_ESI, esi)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.emu_start(_CODE_BASE, return_address, count=32)
    # EFLAGS is caller-clobbered by the i386 ABI; compare function outputs and preserved registers.
    return (
        *(
            emulator.reg_read(register)
            for register in (
                UC_X86_REG_EAX,
                UC_X86_REG_EBP,
                UC_X86_REG_EBX,
                UC_X86_REG_ECX,
                UC_X86_REG_EDI,
                UC_X86_REG_ESI,
                UC_X86_REG_ESP,
            )
        ),
        bytes(emulator.mem_read(initial_esp - 8, 16)),
    )


@pytest.mark.integration
def test_macho_x86_constant_unfolding_mutates_one_object_instruction(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover functions in this object without a symbol table.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 2,
                "max_sequence_length": 10,
                "size_limit": 3.0,
                "seed": 0,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    instruction_file_offset = text_start + _UNFOLDED_INSTRUCTION_OFFSET
    expected_offsets = set(range(instruction_file_offset, instruction_file_offset + len(_ORIGINAL_INSTRUCTION)))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        mutated_instruction = reopened.read_bytes(text_address + _UNFOLDED_INSTRUCTION_OFFSET, 5)
        reopened_disassembly = reopened.r2.cmdj(f"pdj 8 @ {text_address}")

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    emulation_results = [
        (_execute_function_body(original_code, state), _execute_function_body(mutated_code, state))
        for state in _INITIAL_REGISTER_STATES
    ]

    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one zero-constant unfold": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and result["constants_unfolded"] == 1
        and result["size_increase"] == _EXPECTED_SIZE_DELTA
        and len(functions) == 1
        and functions[0]["size"] == _FUNCTION_SIZE
        and len(records) == 1
        and records[0]["original_disasm"] == "mov ecx, 0"
        and records[0]["mutated_disasm"] == "sub ecx, ecx"
        and records[0]["original_bytes"] == _ORIGINAL_INSTRUCTION.hex()
        and records[0]["mutated_bytes"] == _UNFOLDED_INSTRUCTION.hex(),
        "exact instruction and NOP-fill bytes": original[
            instruction_file_offset : instruction_file_offset + len(_ORIGINAL_INSTRUCTION)
        ]
        == _ORIGINAL_INSTRUCTION
        and mutated_instruction == _UNFOLDED_INSTRUCTION
        and reopened_disassembly[2]["disasm"] == "sub ecx, ecx",
        "only the candidate instruction changed": changed_offsets == expected_offsets,
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "Unicorn registers, stack pointer and stack memory match across four inputs": all(
            before == after and before[:7] == (_RETURN_VALUE, ebp, ebx, 0, edi, esi, _STACK_BASE + _INITIAL_ESP_OFFSET)
            for (before, after), (_eax, ebp, ebx, _ecx, edi, esi) in zip(
                emulation_results, _INITIAL_REGISTER_STATES, strict=True
            )
        ),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "instruction_bytes": mutated_instruction.hex(),
            "disassembly": reopened_disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_offsets": sorted(expected_offsets),
        },
    )


@pytest.mark.integration
def test_macho_x86_constant_unfolding_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _prepare_function(binary)
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _new_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == result["constants_unfolded"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained constant-unfolding records")
    expect(not writes, f"probability=0 attempted Mach-O i386 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_constant_unfolding_rejects_live_flag_rewrite_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    # Replace the fixture's dead `mov eax, 42` with `jz +3; nop; nop; nop` so
    # the zeroing candidate's flags are genuinely consumed by an incoming path.
    with Binary(target) as discovery:
        discovery.analyze("aa")
        text = next(section for section in discovery.get_sections() if section["name"].endswith("__text"))
        consumer_offset = int(text["paddr"]) + _FLAGS_CONSUMER_OFFSET
    modified_source = bytearray(target.read_bytes())
    modified_source[consumer_offset : consumer_offset + 5] = bytes.fromhex("7403909090")
    target.write_bytes(modified_source)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        expect(candidate["disasm"] == "mov ecx, 0", f"unexpected unsafe candidate: {candidate!r}")
        expect(candidate["flags_live_after"], f"fixture branch did not make candidate flags live: {candidate!r}")
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"live-flag rewrite was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "live-flag rejection retained mutation records")
    expect(not writes, f"live-flag rejection attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "live-flag rejection changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_constant_unfolding_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, bytes]] = []
    mutation_pass = _new_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        address = int(candidate["addr"])
        original_instruction = binary.read_bytes(address, int(candidate["size"]))
        write_bytes = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append((write_address, bytes(data[:1])))
                expect(write_bytes(write_address, data[:1]), "could not inject partial Mach-O i386 write")
                return False
            return write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
        expect(binary.read_bytes(address, len(original_instruction)) == original_instruction)

    expect(partial_writes and len(partial_writes[0][1]) == 1, "fixture did not reach a partial replacement write")
    expect(result["mutations_applied"] == 0, f"partial constant unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained constant-unfolding records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete Mach-O i386 object")


@pytest.mark.integration
def test_macho_x86_constant_unfolding_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = MorphSession(tmp_path / "macho-x86-constant-unfolding-validation")
    working_path = session.start(_FIXTURE)
    original_image = working_path.read_bytes()
    validations: list[dict[str, Any]] = []
    validation_images: list[bytes] = []
    mutation_pass = _new_pass()

    with Binary(working_path, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)

        def reject_mutation(candidate_binary: Binary, record: dict[str, Any]) -> Any:
            validations.append(record)
            validation_images.append(
                candidate_binary.read_bytes(int(record["start_address"]), len(_ORIGINAL_INSTRUCTION))
            )
            return SimpleNamespace(passed=False)

        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=reject_mutation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O i386 constant unfolding did not reach validator rejection")
    expect(validation_images == [_UNFOLDED_INSTRUCTION], "validator did not inspect the unfolded bytes")
    expect(result["mutations_applied"] == 0, f"validator-rejected unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained constant-unfolding records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the complete Mach-O i386 image")
    expect(session.cleanup(), "Mach-O i386 constant-unfolding validation cleanup failed")
