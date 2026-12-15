"""Bounded Unicorn transaction evidence for x86-64 Mach-O constant unfolding."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RDI,
    UC_X86_REG_RFLAGS,
    UC_X86_REG_RSP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_OFFSET = 0x800
_BITS_64 = 64
_SOURCE = """\
.section __TEXT,__text,regular,pure_instructions
.globl _constant_unfold_target
.p2align 2
_constant_unfold_target:
    nop
    movq $0, %rax
    addq %rdi, %rax
    retq
.subsections_via_symbols
"""
_VALUES = (0, 1, 2, 17, 0x7FFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
_SAVED_REGISTERS = (UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)


def _build_fixture(directory: Path, source: str = _SOURCE) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required to build the x86-64 Mach-O object fixture")
    source_path = directory / "macho_x86_64_constant_unfolding.s"
    target = directory / "macho_x86_64_constant_unfolding.o"
    source_path.write_text(source, encoding="ascii")
    run_command(
        [clang, "-target", "x86_64-apple-macos10.15", "-c", source_path, "-o", target],
        check=True,
        text=True,
        timeout=30,
    )
    return target


def _prepare_function(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aa")
    text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
    binary.r2.cmd(f"af @ {text['vaddr']}")
    binary._functions_cache = None
    functions = binary.get_functions()
    expect(len(functions) == 1, f"expected one x86-64 Mach-O fixture function, got {functions!r}")
    return text, functions[0]


def _configured_pass() -> ConstantUnfoldingPass:
    return ConstantUnfoldingPass(
        {
            "probability": 1.0,
            "max_unfolds_per_function": 1,
            "max_sequence_length": 10,
            "size_limit": 3.0,
            "seed": 7,
        }
    )


def _pin_zero_candidate(
    mutation_pass: ConstantUnfoldingPass,
    binary: Binary,
    function: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    selected = mutation_pass._select_candidates(binary, [function])
    candidates = [insn for _selected_function, instructions in selected for insn in instructions]
    all_disassembly = [insn.get("disasm", "") for insn in candidates]
    candidates = [insn for insn in candidates if insn.get("disasm", "").lower() in {"mov rax, 0", "mov rax, 0x0"}]
    expect(
        len(candidates) == 1,
        f"fixture did not expose one RAX zero move: {candidates!r}; disassembly={all_disassembly!r}",
    )
    candidate = dict(candidates[0])
    monkeypatch.setattr(mutation_pass, "_select_candidates", lambda _binary, _functions: [(function, [candidate])])
    return candidate


def _emulate_function(code: bytes, value: int) -> tuple[int, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_64,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_stack_pointer = _STACK_BASE + _STACK_OFFSET
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_stack_pointer, return_address.to_bytes(8, "little"))
    emulator.reg_write(UC_X86_REG_RDI, value)
    emulator.reg_write(UC_X86_REG_RAX, 0x123456789ABCDEF0)
    emulator.reg_write(UC_X86_REG_RFLAGS, 0x246)
    saved_values = (
        0x1111111122222222,
        0x3333333344444444,
        0x5555555566666666,
        0x7777777788888888,
        0x99999999AAAAAAAA,
        0xBBBBBBBBCCCCCCCC,
    )
    for register, register_value in zip(_SAVED_REGISTERS, saved_values, strict=True):
        emulator.reg_write(register, register_value)
    emulator.reg_write(UC_X86_REG_RSP, initial_stack_pointer)
    emulator.emu_start(_CODE_BASE, return_address, count=16)
    return (
        emulator.reg_read(UC_X86_REG_RAX),
        emulator.reg_read(UC_X86_REG_RDI),
        *(emulator.reg_read(register) for register in _SAVED_REGISTERS),
        emulator.reg_read(UC_X86_REG_RSP),
        emulator.reg_read(UC_X86_REG_RFLAGS),
    )


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_preserves_emulated_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        text, function = _prepare_function(binary)
        architecture = binary.get_arch_info()
        mutation_pass = _configured_pass()
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated_image = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_instruction = reopened.read_bytes(int(candidate["addr"]), int(candidate["size"]))
        disassembly = reopened.r2.cmdj(f"pdj 3 @ {function['addr']}")

    original_code = original_image[int(text["paddr"]) : int(text["paddr"]) + int(text["size"])]
    mutated_code = mutated_image[int(text["paddr"]) : int(text["paddr"]) + int(text["size"])]
    states = [(_emulate_function(original_code, value), _emulate_function(mutated_code, value)) for value in _VALUES]
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, mutated_image, strict=False))
        if before != after
    }
    expected_file_offset = int(text["paddr"]) + int(candidate["addr"]) - int(text["vaddr"])
    expected_image = bytearray(original_image)
    expected_image[expected_file_offset : expected_file_offset + int(candidate["size"])] = bytes.fromhex(
        records[0]["mutated_bytes"]
    )
    expected_changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, expected_image, strict=False))
        if before != after
    }

    checks = {
        "x86-64 Mach-O fixture": architecture.get("arch") == "x86" and architecture.get("bits") == _BITS_64,
        "single exact candidate mutation": result["mutations_applied"] == result["constants_unfolded"] == 1
        and len(records) == 1
        and records[0]["original_disasm"] == "mov rax, 0"
        and records[0]["original_bytes"] == bytes.fromhex("48c7c000000000").hex(),
        "correct replacement and padding": reopened_instruction == bytes.fromhex("4831c090909090")
        and disassembly[0]["disasm"] == "xor rax, rax",
        "only the candidate span changed": changed_offsets == expected_changed_offsets,
        "full register and flags parity over seven inputs": all(before == after for before, after in states),
        "Mach-O image size and header preserved": len(original_image) == len(mutated_image)
        and original_image[:32] == mutated_image[:32],
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "states": states,
            "records": records,
            "candidate": candidate,
            "text": text,
            "readback": reopened_instruction.hex(),
            "disassembly": disassembly,
            "changed_offsets": sorted(changed_offsets),
            "expected_file_offset": expected_file_offset,
        },
    )


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _text, _function = _prepare_function(binary)
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ConstantUnfoldingPass({"probability": 0.0, "seed": 7})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == result["constants_unfolded"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained constant-unfolding records")
    expect(not writes, f"probability=0 attempted Mach-O x86-64 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the full Mach-O x86-64 object")


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_rejects_live_flags_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _SOURCE.replace(
        "    addq %rdi, %rax\n    retq",
        "    jz .Lreturn\n    addq %rdi, %rax\n.Lreturn:\n    retq",
    )
    target = _build_fixture(tmp_path, source)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        mutation_pass = _configured_pass()
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        expect(candidate.get("flags_live_after"), f"branch did not make candidate flags live: {candidate!r}")
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"live-flags rewrite was accepted: {result!r}")
    expect(not mutation_pass.get_records(), "live-flags rejection retained records")
    expect(not writes, f"live-flags rejection attempted writes: {writes!r}")
    expect(target.read_bytes() == original_image, "live-flags rejection changed the full Mach-O x86-64 object")


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    partial_writes: list[bytes] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        candidate = _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        address = int(candidate["addr"])
        original_instruction = binary.read_bytes(address, int(candidate["size"]))
        original_write = binary.write_bytes

        def fail_after_partial_write(write_address: int, data: bytes) -> bool:
            if not partial_writes and write_address == address and data != original_instruction:
                partial_writes.append(bytes(data[:1]))
                expect(original_write(write_address, data[:1]), "could not inject partial Mach-O x86-64 write")
                return False
            return original_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes and partial_writes[0], "fixture did not reach a partial replacement write")
    expect(result["mutations_applied"] == 0, f"partial constant unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the full Mach-O x86-64 object")


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_validation_rejection_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: (validations.append(record) or SimpleNamespace(passed=False)),
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(validations) == 1, f"expected one validator invocation: {validations!r}")
    expect(result["mutations_applied"] == 0, f"validator-rejected unfold was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained mutation records")
    expect(target.read_bytes() == original_image, "validator rejection changed the full Mach-O x86-64 object")


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_validation_exception_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()

    with Binary(target, writable=True) as binary:
        _text, function = _prepare_function(binary)
        _pin_zero_candidate(mutation_pass, binary, function, monkeypatch)

        def fail_validation(_binary: Binary, record: dict[str, Any]) -> Any:
            validations.append(record)
            raise RuntimeError("injected Mach-O x86-64 validation failure")

        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=fail_validation,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(validations) == 1, f"expected one validator invocation: {validations!r}")
    expect(result["mutations_applied"] == 0, f"validator exception was counted as a mutation: {result!r}")
    expect(not mutation_pass.get_records(), "validator exception retained mutation records")
    expect(target.read_bytes() == original_image, "validator exception changed the full Mach-O x86-64 object")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("header_offset", "header_value"),
    ((4, 12), (8, 9)),
    ids=("wrong-cpu-type", "wrong-cpu-subtype"),
)
def test_macho_x86_64_constant_unfolding_rejects_header_architecture_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_offset: int,
    header_value: int,
) -> None:
    target = _build_fixture(tmp_path)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _text, _function = _prepare_function(binary)
        expected_architecture = binary.get_arch_info()
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return original_write(address, data)

        corrupted_image = bytearray(original_image)
        corrupted_image[header_offset : header_offset + 4] = header_value.to_bytes(4, "little")
        target.write_bytes(corrupted_image)
        monkeypatch.setattr(binary, "get_arch_info", lambda: expected_architecture)
        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0 and result.get("reason") == "Mach-O CPU header mismatch", result)
    expect(not mutation_pass.get_records(), "mismatched x86-64 CPU header retained mutation records")
    expect(not writes, f"mismatched x86-64 CPU header attempted writes: {writes!r}")
    expect(target.read_bytes() == bytes(corrupted_image), "header mismatch changed the Mach-O x86-64 object")


@pytest.mark.integration
def test_macho_x86_64_constant_unfolding_accepts_x86_64h_cpu_subtype(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path)
    image = bytearray(target.read_bytes())
    image[8:12] = (8).to_bytes(4, "little")
    target.write_bytes(image)

    architecture = {"arch": "x86", "bits": 64, "endian": "little", "format": "MACH064"}
    expect(
        ConstantUnfoldingPass._macho_header_matches_architecture(SimpleNamespace(path=target), architecture),
        "x86_64h CPU subtype was rejected by the x86-64 profile header check",
    )
