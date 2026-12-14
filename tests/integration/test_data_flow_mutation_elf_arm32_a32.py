"""Bounded emulated data-flow evidence for ELF32 ARM A32 leaf code."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "elf_arm32_data_flow_a32"
_FIXTURE_SOURCE = _FIXTURE.with_suffix(".s")
_FIXTURE_SHA256 = "76ed07111e0b2d7bfae1619c8e73e412e82115a9ac706c8c11ce12197abf9115"
_SECOND_FIXTURE_ASSEMBLY = """\
.syntax unified
.arm
.text
.p2align 2
.globl _start
.type _start,%function
_start:
    bl df_second_safe_leaf
    mov r7, #1
    svc #0
.size _start, .-_start

.p2align 2
.globl df_second_safe_leaf
.type df_second_safe_leaf,%function
df_second_safe_leaf:
    mov r2, r0
    mov r0, r0
    bx lr
.size df_second_safe_leaf, .-df_second_safe_leaf
"""
_SECOND_FIXTURE_SEED = 20261208
_SECOND_FIXTURE_MAX_MUTATIONS = 1
_SECOND_FIXTURE_INPUTS = (
    (0, 0x00000000, {UC_ARM_REG_R4: 0x41414141, UC_ARM_REG_R8: 0x81818181}),
    (7, 0x30000000, {UC_ARM_REG_R5: 0x52525252, UC_ARM_REG_R9: 0x92929292}),
    (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x63636363, UC_ARM_REG_R10: 0xA3A3A3A3}),
    (0x7FFFFFFF, 0xF0000000, {UC_ARM_REG_R7: 0x74747474, UC_ARM_REG_R11: 0xB4B4B4B4}),
)
_ARCHITECTURE = ("arm", 32, "ELF32", "ARM", "little")
_PAGE_SIZE = 0x1000
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_CALLEE_SAVED = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
_ABI_OBSERVABLE_REGISTERS = (UC_ARM_REG_R0, *_CALLEE_SAVED, UC_ARM_REG_SP, UC_ARM_REG_LR)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"], info["endian"]


def _emulate_leaf(code: bytes, r0: int, state: dict[int, int], nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_CODE_BASE, _PAGE_SIZE)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE)
    stop = _CODE_BASE + 0x800
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, stop)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    for register, value in state.items():
        emulator.reg_write(register, value)
    emulator.emu_start(_CODE_BASE, stop, count=64)
    return (
        *(emulator.reg_read(register) for register in _ABI_OBSERVABLE_REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR) & 0xF0000030,
        bytes(emulator.mem_read(_STACK_BASE, _PAGE_SIZE)),
    )


@contextmanager
def _open_fixture(path: Path) -> Iterator[Binary]:
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        for function in binary.get_functions():
            binary.r2.cmd(f"af @ {int(function['addr'])}")
        binary._functions_cache = None
        yield binary


def _copy_fixture(tmp_path: Path) -> tuple[Path, bytes, int, int, list[tuple[Any, ...]]]:
    target = tmp_path / _FIXTURE.name
    original = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    with _open_fixture(target) as binary:
        function = next(function for function in binary.get_functions() if function["name"] == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        code = binary.read_bytes(address, size)
        inputs = (
            (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
            (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
            (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
        )
    before = [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in inputs]
    return target, original, address, size, before


def _build_second_fixture(tmp_path: Path) -> Path:
    """Build an independent A32 ELF with a distinct safe MOV destination."""
    clang, linker = shutil.which("clang"), shutil.which("ld.lld")
    if clang is None or linker is None:
        pytest.skip("independent ELF ARM32/A32 fixture requires clang and ld.lld")
    source = tmp_path / "elf_arm32_data_flow_second.s"
    object_file = tmp_path / "elf_arm32_data_flow_second.o"
    image = tmp_path / "elf_arm32_data_flow_second"
    source.write_text(_SECOND_FIXTURE_ASSEMBLY, encoding="ascii")
    run_command(
        [clang, "--target=armv7-linux-gnueabihf", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [
            linker,
            "-m",
            "armelf_linux_eabi",
            "--image-base=0",
            "--entry=_start",
            "-Ttext=0x2000",
            str(object_file),
            "-o",
            str(image),
        ],
        check=True,
        text=True,
    )
    return image


def _copy_second_fixture(tmp_path: Path) -> tuple[Path, bytes, int, int, list[tuple[Any, ...]]]:
    source = _build_second_fixture(tmp_path)
    target = tmp_path / f"working-{source.name}"
    original = source.read_bytes()
    shutil.copyfile(source, target)
    with _open_fixture(target) as binary:
        expect(_architecture(binary) == _ARCHITECTURE, "second fixture is not little-endian ELF32 ARM")
        function = next(
            function
            for function in binary.get_functions()
            if str(function["name"]).removeprefix("sym.") == "df_second_safe_leaf"
        )
        address, size = int(function["addr"]), int(function["size"])
        code = binary.read_bytes(address, size)
    before = [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in _SECOND_FIXTURE_INPUTS]
    return target, original, address, size, before


def _new_validation_session(tmp_path: Path, source: Path, name: str) -> tuple[MorphSession, Path, bytes]:
    original = source.read_bytes()
    session = MorphSession(tmp_path / name)
    target = session.start(source)
    return session, target, original


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_mutates_only_supported_leaf_and_preserves_abi(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(_FIXTURE_SOURCE.is_file() and hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with _open_fixture(target) as binary:
        architecture = _architecture(binary)
        text = next(section for section in binary.get_sections() if str(section["name"]) == ".text")
        text_start = int(text["vaddr"])
        text_file_start = int(text["paddr"])
        functions = {str(function["name"]).removeprefix("sym."): function for function in binary.get_functions()}
        safe_function = next(function for function in binary.get_functions() if function["name"] == "entry0")
        branch_function = functions["df_branch_leaf"]
        memory_function = functions["df_memory_leaf"]
        safe_address = int(safe_function["addr"])
        branch_address = int(branch_function["addr"])
        memory_address = int(memory_function["addr"])
        safe_original = binary.read_bytes(safe_address, int(safe_function["size"]))
        branch_original = binary.read_bytes(branch_address, int(branch_function["size"]))
        memory_original = binary.read_bytes(memory_address, int(memory_function["size"]))
        inputs = (
            (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
            (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
            (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
        )
        before = [_emulate_leaf(safe_original, r0, state, nzcv) for r0, nzcv, state in inputs]

        mutation_pass = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261207})
        branch_candidates = mutation_pass._analyze_candidates(binary, branch_function, "arm32_a32")
        memory_candidates = mutation_pass._analyze_candidates(binary, memory_function, "arm32_a32")
        result = mutation_pass.apply(binary)
        safe_mutated = binary.read_bytes(safe_address, int(safe_function["size"]))
        branch_after = binary.read_bytes(branch_address, int(branch_function["size"]))
        memory_after = binary.read_bytes(memory_address, int(memory_function["size"]))
        after = [_emulate_leaf(safe_mutated, r0, state, nzcv) for r0, nzcv, state in inputs]
        records = [record.to_dict() for record in mutation_pass.get_records()]
        support = mutation_pass.get_support()
        binary.save()

    mutated = target.read_bytes()
    changed_offsets = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original, mutated, strict=True))
        if before_byte != after_byte
    }
    safe_file_start = text_file_start + safe_address - text_start
    record_original = bytes.fromhex(records[0]["original_bytes"])
    record_mutated = bytes.fromhex(records[0]["mutated_bytes"])
    expected_changed_offsets = {
        safe_file_start + index
        for index, (before_byte, after_byte) in enumerate(zip(record_original, record_mutated, strict=True))
        if before_byte != after_byte
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    checks = {
        "pinned little-endian ELF32 ARM fixture": architecture == reopened_architecture == _ARCHITECTURE,
        "one real liveness-guided register substitution": result["mutations_applied"] == 1
        and result["functions_mutated"] == 1
        and len(records) == 1
        and records[0]["function_address"] == safe_address
        and records[0]["original_disasm"] == "mov r1, r0"
        and records[0]["mutated_disasm"] == "mov r12, r0"
        and records[0]["metadata"]["original_register"] == "r1"
        and records[0]["metadata"]["substitute_register"] == "r12",
        "analysis rejects branch and memory functions": branch_candidates == memory_candidates == [],
        "unsupported functions remain byte-identical": branch_after == branch_original
        and memory_after == memory_original,
        "AAPCS return, preserved registers, SP, LR, flags, and stack memory match": before == after,
        "only recorded destination-register encoding changed": changed_offsets == expected_changed_offsets
        and changed_offsets <= set(range(text_file_start, text_file_start + int(text["size"]))),
        "ELF layout and support declaration remain bounded": len(original) == len(mutated)
        and ("ELF", "arm") in support.target_cells,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, original, address, _size, before = _copy_fixture(tmp_path)
    with _open_fixture(target) as binary:
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "seed": 20261207})
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied ELF ARM32/A32 mutations: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF ARM32/A32 mutation records")
    expect(target.read_bytes() == original, "probability=0 changed the complete ELF ARM32/A32 image")
    with _open_fixture(target) as restored:
        function = next(function for function in restored.get_functions() if function["name"] == "entry0")
        code = restored.read_bytes(int(function["addr"]), int(function["size"]))
    inputs = (
        (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
        (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
        (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
    )
    expect(
        [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in inputs] == before,
        f"probability=0 changed ELF ARM32/A32 observables at 0x{address:x}",
    )


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original, address, size, before = _copy_fixture(tmp_path)
    partial_writes: list[tuple[int, bytes]] = []
    with _open_fixture(target) as binary:
        function = next(function for function in binary.get_functions() if function["name"] == "entry0")
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                first_changed = next(
                    index for index, pair in enumerate(zip(old, data, strict=True)) if pair[0] != pair[1]
                )
                prefix_length = first_changed + 1
                expect(prefix_length < len(data), "ELF ARM32/A32 DFM instruction has no partial-write range")
                expect(real_write(write_address, data[:prefix_length]), "could not inject partial A32 write")
                partial_writes.append((write_address, bytes(data)))
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)

    expect(partial_writes, "ELF ARM32/A32 DFM did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial-write mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF ARM32/A32 DFM records")
    expect(target.read_bytes() == original, "partial-write rollback changed the complete ELF ARM32/A32 image")
    with _open_fixture(target) as restored:
        function = next(function for function in restored.get_functions() if function["name"] == "entry0")
        expect(
            int(function["addr"]) == address and int(function["size"]) == size,
            "partial-write rollback changed the target function",
        )
        code = restored.read_bytes(address, size)
    inputs = (
        (0, 0x00000000, {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R8: 0x88888888}),
        (1, 0x30000000, {UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R9: 0x99999999}),
        (0xFFFFFFFF, 0x90000000, {UC_ARM_REG_R6: 0x66666666, UC_ARM_REG_R10: 0xAAAAAAAA}),
    )
    expect(
        [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in inputs] == before,
        "partial-write rollback changed ELF ARM32/A32 observables",
    )


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_unrecoverable_rollback_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original, _address, _size, _before = _copy_fixture(tmp_path)
    partial_writes: list[tuple[int, bytes, bytes]] = []
    with _open_fixture(target) as binary:
        function = next(function for function in binary.get_functions() if function["name"] == "entry0")
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                first_changed = next(
                    index for index, pair in enumerate(zip(old, data, strict=True)) if pair[0] != pair[1]
                )
                prefix_length = first_changed + 1
                expect(prefix_length < len(data), "ELF ARM32/A32 DFM instruction has no rollback test range")
                expect(real_write(write_address, data[:prefix_length]), "could not inject partial A32 write")
                partial_writes.append((write_address, bytes(data), old))
                return False
            if partial_writes and write_address == partial_writes[0][0] and data == partial_writes[0][2]:
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261207})
        with pytest.raises(MutationRollbackError, match="Failed to restore data-flow mutation bytes"):
            mutation_pass.apply(binary)

    expect(partial_writes, "ELF ARM32/A32 DFM did not reach the injected partial write")
    expect(not mutation_pass.get_records(), "unrecoverable rollback retained ELF ARM32/A32 mutation records")
    expect(target.read_bytes() != original, "injected unrecoverable rollback unexpectedly restored the image")


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    session, target, original = _new_validation_session(tmp_path, _FIXTURE, "elf-arm32-a32-data-flow-rejection")
    with _open_fixture(target) as source:
        function = next(function for function in source.get_functions() if function["name"] == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        before = _emulate_leaf(source.read_bytes(address, size), 0x12345678, {}, 0xA0000000)

    validations: list[dict[str, Any]] = []
    mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261207})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with _open_fixture(target) as binary:
        result = mutation_pass.apply(binary)

    expect(validations, "ELF ARM32/A32 DFM did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF ARM32/A32 DFM records")
    expect(target.read_bytes() == original, "validation rejection changed the complete ELF ARM32/A32 image")
    with _open_fixture(target) as restored:
        function = next(function for function in restored.get_functions() if function["name"] == "entry0")
        code = restored.read_bytes(address, int(function["size"]))
    expect(_emulate_leaf(code, 0x12345678, {}, 0xA0000000) == before, "validation rejection changed ABI state")
    expect(session.cleanup(), "ELF ARM32/A32 DFM validation-rejection session cleanup failed")


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_validator_exception_restores_full_image(tmp_path: Path) -> None:
    session, target, original = _new_validation_session(tmp_path, _FIXTURE, "elf-arm32-a32-data-flow-validator-error")
    with _open_fixture(target) as source:
        function = next(function for function in source.get_functions() if function["name"] == "entry0")
        address, size = int(function["addr"]), int(function["size"])
        before = _emulate_leaf(source.read_bytes(address, size), 0x87654321, {}, 0x50000000)

    mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261207})

    def raise_validation_error(_binary: Any, _record: dict[str, Any]) -> Any:
        raise ValueError("injected ELF ARM32/A32 validator exception")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with (
        _open_fixture(target) as binary,
        pytest.raises(RuntimeError, match="data-flow mutation validation failed") as error,
    ):
        mutation_pass.apply(binary)

    expect(isinstance(error.value.__cause__, ValueError), "validator exception cause was not preserved")
    expect(not mutation_pass.get_records(), "validator exception retained ELF ARM32/A32 mutation records")
    expect(target.read_bytes() == original, "validator exception changed the complete ELF ARM32/A32 image")
    with _open_fixture(target) as restored:
        function = next(function for function in restored.get_functions() if function["name"] == "entry0")
        code = restored.read_bytes(address, int(function["size"]))
    expect(_emulate_leaf(code, 0x87654321, {}, 0x50000000) == before, "validator exception changed ABI state")
    expect(session.cleanup(), "ELF ARM32/A32 DFM validator-exception session cleanup failed")


def test_elf_arm32_a32_gate_rejects_other_targets_and_instruction_classes() -> None:
    expect(DataFlowMutationPass._normalize_architecture("arm", 32) == "arm")
    expect(
        DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32") == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32", is_elf_arm32_a32=True) is None
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "ELF32", is_macho_arm32_a32=True)
        == "unsupported format"
        and DataFlowMutationPass._unsupported_target_reason("arm32_a32", "MACH0", is_elf_arm32_a32=True)
        == "unsupported format"
    )
    supported = DataFlowMutationPass._has_unsupported_arm32_a32_instruction
    expect(not supported({"disasm": "mov r12, r0", "size": 4}))
    expect(not supported({"disasm": "bx lr", "size": 4}))
    expect(supported({"disasm": "movs r0, r1", "size": 4}))
    expect(supported({"disasm": "ldr r1, [r0]", "size": 4}))
    expect(supported({"disasm": "beq 0x20", "size": 4}))
    expect(supported({"disasm": "mov r1, r0", "size": 2}))


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_second_fixture_preserves_abi(tmp_path: Path) -> None:
    target, _original, address, size, before = _copy_second_fixture(tmp_path)
    with _open_fixture(target) as binary:
        mutation_pass = DataFlowMutationPass(
            {
                "probability": 1.0,
                "max_mutations_per_function": _SECOND_FIXTURE_MAX_MUTATIONS,
                "seed": _SECOND_FIXTURE_SEED,
            }
        )
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, size)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    after = [_emulate_leaf(mutated_code, r0, state, nzcv) for r0, nzcv, state in _SECOND_FIXTURE_INPUTS]
    expect(result["mutations_applied"] == 1, f"second A32 fixture applied no DFM mutation: {result!r}")
    expect(
        len(records) == 1
        and records[0]["function_address"] == address
        and records[0]["original_disasm"] == "mov r2, r0"
        and records[0]["mutated_disasm"] == "mov r1, r0"
        and records[0]["metadata"]["original_register"] == "r2"
        and records[0]["metadata"]["substitute_register"] == "r1",
        f"second A32 fixture did not use its independent MOV candidate: {records!r}",
    )
    expect(before == after, "second ELF ARM32/A32 fixture changed AAPCS observable state")


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_second_fixture_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, original, address, size, before = _copy_second_fixture(tmp_path)
    with _open_fixture(target) as binary:
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "seed": _SECOND_FIXTURE_SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"second A32 fixture mutated at probability=0: {result!r}")
    expect(not mutation_pass.get_records(), "second A32 fixture retained probability-zero records")
    expect(target.read_bytes() == original, "second A32 fixture probability=0 changed the complete ELF image")
    with _open_fixture(target) as restored:
        function = next(
            function
            for function in restored.get_functions()
            if str(function["name"]).removeprefix("sym.") == "df_second_safe_leaf"
        )
        code = restored.read_bytes(int(function["addr"]), int(function["size"]))
    after = [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in _SECOND_FIXTURE_INPUTS]
    expect(address > 0 and size > 0 and before == after, "second fixture probability=0 changed ABI state")


@pytest.mark.integration
def test_elf_arm32_a32_data_flow_second_fixture_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, original, address, size, before = _copy_second_fixture(tmp_path)
    partial_writes: list[tuple[int, bytes]] = []
    with _open_fixture(target) as binary:
        function = next(
            function
            for function in binary.get_functions()
            if str(function["name"]).removeprefix("sym.") == "df_second_safe_leaf"
        )
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                changed = next(index for index, pair in enumerate(zip(old, data, strict=True)) if pair[0] != pair[1])
                prefix_size = changed + 1
                expect(prefix_size < len(data), "second A32 fixture has no partial-write range")
                expect(real_write(write_address, data[:prefix_size]), "could not inject second-fixture partial write")
                partial_writes.append((write_address, bytes(data)))
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": _SECOND_FIXTURE_SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "second A32 fixture did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"second-fixture partial write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "second-fixture partial-write rollback retained records")
    expect(target.read_bytes() == original, "second-fixture partial-write rollback changed the full ELF image")
    with _open_fixture(target) as restored:
        function = next(
            function
            for function in restored.get_functions()
            if str(function["name"]).removeprefix("sym.") == "df_second_safe_leaf"
        )
        expect(int(function["addr"]) == address and int(function["size"]) == size)
        code = restored.read_bytes(address, size)
    after = [_emulate_leaf(code, r0, state, nzcv) for r0, nzcv, state in _SECOND_FIXTURE_INPUTS]
    expect(before == after, "second-fixture partial-write rollback changed AAPCS observable state")
