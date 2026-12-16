"""Native evidence for 64-bit ELF x86-64 general-purpose zeroing rewrites."""

from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import pattern_integration
from r2morph.mutations.pattern_generators import generator_xor_reg_reg
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_EXTENDED_REGISTER_INDEX = 8
_X86_64_REGISTER_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
_REGISTER_INDEX = {name: index for index, name in enumerate(_X86_64_REGISTER_NAMES)}
_REGISTER_32 = {
    "rax": "eax",
    "rcx": "ecx",
    "rdx": "edx",
    "rbx": "ebx",
    "rbp": "ebp",
    "rsi": "esi",
    "rdi": "edi",
    **{f"r{i}": f"r{i}d" for i in range(8, 16)},
}
_REGISTERS = tuple(register for register in _REGISTER_INDEX if register != "rsp")
_MOV_BYTES = {
    register: bytes((0x48 | (index >> 3), 0xC7, 0xC0 | (index & 0x07), 0, 0, 0, 0))
    for register, index in _REGISTER_INDEX.items()
    if register != "rsp"
}
_XOR_BYTES = {
    register: bytes(
        (
            0x48 | (0x05 if index >= _EXTENDED_REGISTER_INDEX else 0),
            0x31,
            0xC0 | ((index & 0x07) << 3) | (index & 0x07),
        )
    )
    for register, index in _REGISTER_INDEX.items()
    if register != "rsp"
}


def _mutated_bytes(register: str) -> bytes:
    replacement = _XOR_BYTES[register]
    return replacement + b"\x90" * (len(_MOV_BYTES[register]) - len(replacement))


def _build_fixture(tmp_path: Path, name: str, register: str, *, carry_live: bool = False) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires an x86-64 ELF compiler")
    source = tmp_path / f"{name}.S"
    target = tmp_path / name
    entry = (
        "    stc\n    call target\n    mov %eax, %edi\n    mov $60, %eax\n    syscall\n"
        if carry_live
        else f"    call target\n    mov %{_REGISTER_32[register]}, %edi\n    mov $60, %eax\n    syscall\n"
    )
    target_tail = "    jc 1f\n    mov $2, %eax\n    ret\n1:\n    mov $1, %eax\n    ret\n" if carry_live else "    ret\n"
    source.write_text(
        f"""
.section .text
.global _start
.type _start,@function
_start:
{entry}.size _start, .-_start
.global target
.type target,@function
target:
    mov $0, %{register}
    .rept 10
    nop
    .endr
{target_tail}
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
        encoding="ascii",
    )
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(target)],
        check=True,
        capture_output=True,
    )
    return target


def _candidate_address(binary: Any, register: str) -> int:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("target"))
    disassembly = f"mov {register}, 0"
    instruction = next(
        item
        for item in binary.get_function_disasm(function["addr"])
        if str(item.get("disasm", "")).lower() == disassembly
    )
    original_bytes = _MOV_BYTES[register]
    expect(
        instruction.get("size") == len(original_bytes)
        and instruction.get("bytes") == original_bytes.hex()
        and not instruction.get("reloc"),
        f"unexpected MOV {register.upper()},0 candidate: {instruction!r}",
    )
    return int(instruction["addr"])


def _new_pass(probability: float) -> PatternSubstitutionPass:
    return PatternSubstitutionPass({"probability": probability, "seed": 20261216, "max_substitutions_per_function": 1})


def _select_zero_pool(mutation_pass: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    integration = mutation_pass._integration
    enumerate_edits = integration.enumerate_substitutions

    def choose_xor(population: list[Any], **kwargs: Any) -> list[Any]:
        if generator_xor_reg_reg in population:
            return [generator_xor_reg_reg] * int(kwargs["k"])
        return original_choices(population, **kwargs)

    original_choices = pattern_integration.random.choices
    monkeypatch.setattr(pattern_integration.random, "choices", choose_xor)
    monkeypatch.setattr(
        integration,
        "enumerate_substitutions",
        lambda instructions, os_type="linux": [
            edit for edit in enumerate_edits(instructions, os_type) if edit["pool"] == "set_reg_to_0"
        ],
    )


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_gpr_zero_to_xor_preserves_native_result_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    target = _build_fixture(tmp_path, f"{register}-zero-to-xor", register)
    original = run_command([str(target)], capture_output=True)
    mutation_pass = _new_pass(1.0)
    _select_zero_pool(mutation_pass, monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary, register)
        result = mutation_pass.apply(binary)
        record = mutation_pass.get_records()[0]
        mutated = binary.read_bytes(address, len(_MOV_BYTES[register]))
        binary.save()
    changed = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 1, result)
    expect(mutated == _mutated_bytes(register), f"unexpected {register.upper()} XOR bytes: {mutated.hex()}")
    expect(
        record.original_disasm == f"mov {register}, 0" and record.mutated_disasm == f"xor {register}, {register}",
        record.to_dict(),
    )
    expect(
        record.original_bytes == _MOV_BYTES[register].hex() and record.mutated_bytes == _mutated_bytes(register).hex(),
        record.to_dict(),
    )
    expect(changed.returncode == original.returncode == 0, (original, changed))


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_gpr_zero_to_xor_rejects_live_carry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    target = _build_fixture(tmp_path, f"{register}-zero-to-xor-live-carry", register, carry_live=True)
    original = target.read_bytes()
    execution = run_command([str(target)], capture_output=True)
    mutation_pass = _new_pass(1.0)
    _select_zero_pool(mutation_pass, monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _candidate_address(binary, register)
        result = mutation_pass.apply(binary)
        binary.save()
    changed = run_command([str(target)], capture_output=True)
    expect(execution.returncode == 1 and changed.returncode == 1, (execution, changed))
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, f"live-CF {register.upper()}-to-XOR rejection changed the ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_gpr_zero_to_xor_probability_zero_is_full_image_noop(tmp_path: Path, register: str) -> None:
    target = _build_fixture(tmp_path, f"{register}-zero-to-xor-noop", register)
    original = target.read_bytes()
    mutation_pass = _new_pass(0.0)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(
        target.read_bytes() == original,
        f"probability-zero {register.upper()}-to-XOR changed the complete ELF image",
    )


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_gpr_zero_to_xor_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    target = _build_fixture(tmp_path, f"{register}-zero-to-xor-partial", register)
    original = target.read_bytes()
    mutation_pass = _new_pass(1.0)
    _select_zero_pool(mutation_pass, monkeypatch)
    injected = False
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary, register)
        read_bytes, write_bytes = binary.read_bytes, binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            nonlocal injected
            if location == address and not injected and read_bytes(location, len(data)) != data:
                expect(
                    data == _mutated_bytes(register),
                    f"unexpected {register.upper()} replacement bytes: {data.hex()}",
                )
                injected = True
                expect(write_bytes(location, data[:1]), f"could not inject partial {register.upper()}-to-XOR write")
                return False
            return write_bytes(location, data)

        binary.write_bytes = partial_write
        result = mutation_pass.apply(binary)
        binary.save()
    expect(injected, f"{register.upper()}-to-XOR did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, f"partial {register.upper()}-to-XOR rollback changed the full image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_gpr_zero_to_xor_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    target = _build_fixture(tmp_path, f"{register}-zero-to-xor-validation", register)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass(1.0)
    _select_zero_pool(mutation_pass, monkeypatch)
    mutation_pass._validation_manager = SimpleNamespace(
        validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False)
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(len(validations) == 1, validations)
    expect(validations[0]["original_bytes"] == _MOV_BYTES[register].hex(), validations[0])
    expect(validations[0]["mutated_bytes"] == _mutated_bytes(register).hex(), validations[0])
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, f"validator rejection changed full {register.upper()}-to-XOR image")
