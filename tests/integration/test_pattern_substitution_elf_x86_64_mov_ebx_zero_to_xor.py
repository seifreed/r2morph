"""Native evidence for exact ELF x86-64 MOV EBX,0 to XOR EBX,EBX."""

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
from r2morph.mutations.pattern_generators import generator_xor_reg_reg
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.integration.test_pattern_substitution_pass import _build_native_pattern_fixture, _inject_partial_write

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_POOL = "set_reg_to_0"
_MOV_BYTES = bytes.fromhex("bb 00 00 00 00")
_XOR_BYTES = bytes.fromhex("31 db")
_MUTATED_BYTES = _XOR_BYTES + b"\x90" * (len(_MOV_BYTES) - len(_XOR_BYTES))
_INPUT_VALUES = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFFFFFFFFFF)
_INITIAL_FLAGS = (0x202, 0x203, 0x246, 0xA92)
_OBSERVABLE_SIZE = 16


def _assembly(value: int, flags: int, *, carry_live: bool = False) -> str:
    if carry_live:
        return rf"""
.section .text
.global _start
.type _start,@function
_start:
    movabs ${value:#x}, %rbx
    stc
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    mov $0, %ebx
    jc 1f
    mov $2, %eax
    ret
1:
    mov $1, %eax
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
"""
    return rf"""
.section .text
.global _start
.type _start,@function
_start:
    movabs ${value:#x}, %rbx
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
    mov $0, %ebx
    mov %rbx, observed(%rip)
    mov %r10, observed+8(%rip)
    .rept 4
    nop
    .endr
    ret
.size target, .-target
.section .data
.balign 8
observed: .quad 0, 0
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
        if " ".join(str(instruction.get("disasm", "")).lower().split()) == "mov ebx, 0"
    )
    expect(
        candidate.get("size") == len(_MOV_BYTES)
        and candidate.get("bytes") == _MOV_BYTES.hex()
        and not candidate.get("reloc"),
        f"fixture did not produce exact relocation-free MOV EBX,0: {candidate!r}",
    )
    return function, candidate


def _restrict_to_target(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> tuple[int, bytes]:
    function, candidate = _candidate(binary)
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    address = int(candidate["addr"])
    return address, binary.read_bytes(address, len(_MOV_BYTES))


def _select_xor_generator(monkeypatch: pytest.MonkeyPatch, mutation_pass: PatternSubstitutionPass) -> None:
    choices = randomness.choices
    enumerate_substitutions = mutation_pass._integration.enumerate_substitutions

    def choose_xor(population: list[Any], **kwargs: Any) -> list[Any]:
        if generator_xor_reg_reg in population:
            return [generator_xor_reg_reg] * int(kwargs["k"])
        return choices(population, **kwargs)

    def select_set_reg_pool(instructions: list[Any], os_type: str = "linux") -> list[dict[str, Any]]:
        return [edit for edit in enumerate_substitutions(instructions, os_type) if edit["pool"] == _POOL]

    monkeypatch.setattr(randomness, "choices", choose_xor)
    monkeypatch.setattr(mutation_pass._integration, "enumerate_substitutions", select_set_reg_pool)


def _require_native() -> None:
    if not _LINUX_X86_64:
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")


@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
@pytest.mark.parametrize("value", _INPUT_VALUES)
def test_elf_x86_64_mov_ebx_zero_to_xor_preserves_native_result_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-ebx-zero-to-xor", value, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutated_bytes = binary.read_bytes(address, len(_MOV_BYTES))
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(original_bytes == _MOV_BYTES, f"unexpected MOV EBX,0 bytes: {original_bytes.hex()}")
    expect(mutated_bytes == _MUTATED_BYTES, f"unexpected XOR+NOP bytes: {mutated_bytes.hex()}")
    expect(
        records[0].original_disasm == "mov ebx, 0"
        and records[0].mutated_disasm == "xor ebx, ebx"
        and records[0].metadata.get("pattern_pool") == _POOL,
        records[0].to_dict(),
    )
    expect(original_output.returncode == mutated_output.returncode == 0, (original_output, mutated_output))
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "observable size changed")
    expect(original_output.stdout == mutated_output.stdout, "MOV→XOR changed native output")
    rbx, flags_before = struct.unpack("<QQ", mutated_output.stdout)
    expect(rbx == 0, f"MOV-to-XOR did not zero RBX from input {value:#x}: {rbx:#x}")
    expect((flags_before & 0x8D5) == (flags & 0x8D5), "fixture did not establish requested status flags")


@pytest.mark.parametrize("value", _INPUT_VALUES)
def test_elf_x86_64_mov_ebx_zero_to_xor_rejects_live_carry_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int
) -> None:
    _require_native()
    binary_path = _build_native_pattern_fixture(
        tmp_path,
        "mov-ebx-zero-live-carry",
        _assembly(value, 0x203, carry_live=True),
    )
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == 1, f"live-CF source fixture returned unexpected status: {original_output!r}")
    mutation_pass = _new_pass()
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-CF MOV-to-XOR rejection changed the image")
    expect(mutated_output.returncode == original_output.returncode == 1, (original_output, mutated_output))


def test_elf_x86_64_mov_ebx_zero_to_xor_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-ebx-zero-to-xor-noop")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero MOV-to-XOR changed the full ELF image")


def test_elf_x86_64_mov_ebx_zero_to_xor_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-ebx-zero-to-xor-partial")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        partial_write_state = _inject_partial_write(binary)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(partial_write_state), "MOV-to-XOR did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial MOV-to-XOR rollback changed the full ELF image")


def test_elf_x86_64_mov_ebx_zero_to_xor_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "mov-ebx-zero-to-xor-validator")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_target(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(len(validation_calls) == 1, f"expected one validator call: {validation_calls!r}")
    expect(
        validation_calls[0]["original_bytes"] == _MOV_BYTES.hex()
        and validation_calls[0]["mutated_bytes"] == _MUTATED_BYTES.hex()
        and validation_calls[0]["metadata"].get("pattern_pool") == _POOL,
        validation_calls[0],
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full MOV-to-XOR image")
