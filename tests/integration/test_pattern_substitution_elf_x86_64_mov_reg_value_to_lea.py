"""Native evidence for the exact ELF x86-64 MOV RAX,RBX to LEA profile."""

from __future__ import annotations

import importlib.util
import platform
import struct
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.utils.assertions import expect
from tests.utils.process import run_command

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)

from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.mutations.pattern_generators import generator_lea_reg_reg
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.integration.test_pattern_substitution_pass import _build_native_pattern_fixture, _inject_partial_write

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_VALUES = (0, 1, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
_FLAGS = (0x202, 0x203, 0x246, 0xA92)
_STATUS_FLAGS = 0x8D5
_OBSERVABLE_SIZE = 32
_INSTRUCTION_SIZE = 3
_MOV_BYTES = bytes.fromhex("48 89 d8")
_LEA_BYTES = bytes.fromhex("48 8d 03")


def _assembly(value: int, flags: int) -> str:
    return rf"""
.section .text
.global _start
.type _start,@function
_start:
    movabs ${value:#x}, %rbx
    movabs $0x1122334455667788, %rax
    pushq ${flags:#x}
    popfq
    call target
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov ${_OBSERVABLE_SIZE}, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    pushfq
    pop %r10
    mov %rbx, %rax
    pushfq
    pop %r11
    mov %rax, observed(%rip)
    mov %rbx, observed+8(%rip)
    mov %r10, observed+16(%rip)
    mov %r11, observed+24(%rip)
    .rept 4
    nop
    .endr
    ret
.size target, .-target

.section .data
.balign 8
observed: .quad 0, 0, 0, 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, value: int = 0x123456789ABCDEF0, flags: int = 0xA92) -> Path:
    return _build_native_pattern_fixture(tmp_path, name, _assembly(value, flags))


def _new_pass(probability: float = 1.0) -> PatternSubstitutionPass:
    return PatternSubstitutionPass({"probability": probability, "max_substitutions_per_function": 1, "seed": 20261216})


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(function for function in binary.get_functions() if str(function.get("name", "")).endswith("target"))


def _candidate(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    function = _target_function(binary)
    candidate = next(
        instruction
        for instruction in binary.get_function_disasm(int(function["addr"]))
        if " ".join(str(instruction.get("disasm", "")).lower().split()) == "mov rax, rbx"
    )
    expect(
        candidate.get("size") == _INSTRUCTION_SIZE
        and candidate.get("bytes") == _MOV_BYTES.hex()
        and not candidate.get("reloc"),
        f"fixture did not produce exact relocation-free MOV RAX,RBX: {candidate!r}",
    )
    return function, candidate


def _restrict_to_target(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> tuple[int, bytes]:
    function, candidate = _candidate(binary)
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    address = int(candidate["addr"])
    return address, binary.read_bytes(address, _INSTRUCTION_SIZE)


def _force_mov_reg_lea(monkeypatch: pytest.MonkeyPatch) -> None:
    original_choices = randomness.choices

    def choose_lea(population: list[object], **kwargs: object) -> list[object]:
        if generator_lea_reg_reg in population:
            return [generator_lea_reg_reg] * int(kwargs["k"])
        return original_choices(population, **kwargs)

    monkeypatch.setattr(randomness, "choices", choose_lea)


def _assert_exact_record(mutation_pass: PatternSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact MOV-to-LEA record: {records!r}")
    record = records[0]
    expect(
        record.original_disasm.lower() == "mov rax, rbx"
        and record.mutated_disasm.lower() == "lea rax, [rbx]"
        and record.metadata.get("pattern_pool") == "mov_reg_value",
        f"rewrite escaped the exact MOV RAX,RBX profile: {record.to_dict()!r}",
    )


def _require_native() -> None:
    if not _LINUX_X86_64:
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")


@pytest.mark.parametrize("flags", _FLAGS)
@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_mov_rax_rbx_to_lea_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-rax-rbx-lea", value, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_mov_reg_lea(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"MOV RAX,RBX pool was not applied: {result!r}")
        _assert_exact_record(mutation_pass)
        expect(original_bytes == _MOV_BYTES, f"unexpected original bytes: {original_bytes.hex()}")
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == _LEA_BYTES,
            "replacement did not use exact LEA RAX,[RBX] encoding",
        )
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "observable size changed")
    expect(original_output.stdout == mutated_output.stdout, "MOV→LEA changed native registers or status flags")
    rax, rbx, flags_before, flags_after = struct.unpack("<QQQQ", mutated_output.stdout)
    expect((rax, rbx) == (value, value), "RAX/RBX values differ from the exact input")
    expect((flags_before & _STATUS_FLAGS) == (flags & _STATUS_FLAGS), "fixture did not establish requested flags")
    expect((flags_before & _STATUS_FLAGS) == (flags_after & _STATUS_FLAGS), "MOV→LEA changed status flags")


def test_elf_x86_64_mov_rax_rbx_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-rax-rbx-lea-zero")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_mov_reg_lea(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero MOV-to-LEA changed the full ELF image")


def test_elf_x86_64_mov_rax_rbx_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-rax-rbx-lea-partial")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_mov_reg_lea(monkeypatch)
    partial_write_state: dict[str, int] = {}
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        partial_write_state = _inject_partial_write(binary)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(partial_write_state), "MOV-to-LEA did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full ELF image")


def test_elf_x86_64_mov_rax_rbx_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-rax-rbx-lea-validator")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_mov_reg_lea(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), "MOV-to-LEA did not reach validator")
    expect(
        validation_calls[0]["metadata"].get("pattern_pool") == "mov_reg_value",
        f"validator observed an unrelated pool: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full ELF image")
