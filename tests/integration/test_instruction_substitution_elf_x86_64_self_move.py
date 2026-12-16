"""Exact native evidence for ELF x86-64 GPR self-move substitutions."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_LINUX_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
_STATUS_FLAGS_MASK = 0xCD5
_INITIAL_FLAGS = (0x2, 0x3, 0x46, 0x892)
_REGISTER_VALUE = 0x89ABCDEF01234567
_EXTENDED_REGISTER_BIT = 0x08
_REGISTER_CODES = {
    "rax": 0,
    "rcx": 1,
    "rdx": 2,
    "rbx": 3,
    "rbp": 5,
    "rsi": 6,
    "rdi": 7,
    **{f"r{index}": index for index in range(8, 16)},
}
_REGISTERS = tuple(_REGISTER_CODES)
_OBSERVABLE_SIZE = 32
_INSTRUCTION_SIZE = 3


def _instruction_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    if register == "rax":
        return bytes((0x48, 0x89, 0xC0)), bytes((0x48, 0x90))
    rex = 0x4D if code & _EXTENDED_REGISTER_BIT else 0x48
    modrm = 0xC0 | ((code & 7) << 3) | (code & 7)
    return bytes((rex, 0x89, modrm)), bytes((rex, 0x87, modrm))


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(flags: int, register: str) -> str:
    scratch = "r10" if register == "r11" else "r11"
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movabs ${_REGISTER_VALUE:#x}, %{register}
    pushq ${flags:#x}
    popfq
    call compute
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov ${_OBSERVABLE_SIZE}, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.type compute,@function
compute:
    pushfq
    pop %{scratch}
    mov %{register}, observed(%rip)
    mov %{scratch}, observed+8(%rip)
    mov %{register}, %{register}
    pushfq
    pop %{scratch}
    mov %{register}, observed+16(%rip)
    mov %{scratch}, observed+24(%rip)
    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 8
observed: .quad 0, 0, 0, 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, register: str, flags: int = 0x892) -> Path:
    compiler = _require_native()
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(flags, register), encoding="ascii")
    run_command(
        [compiler, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return binary_path


def _new_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    return InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "strict_size": False,
            "seed": 20261216,
        }
    )


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        item
        for item in instructions
        if " ".join(str(item.get("disasm", "")).lower().split()) == f"mov {register}, {register}"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original_bytes = binary.read_bytes(address, size)
    move_bytes, _ = _instruction_bytes(register)
    expect(size == _INSTRUCTION_SIZE and original_bytes == move_bytes, f"unexpected source encoding: {candidate!r}")
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda requested: [candidate] if requested == function_address else [],
    )
    return address, original_bytes


def _force_self_xchg(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"xchg {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _expect_record(mutation_pass: InstructionSubstitutionPass, register: str) -> None:
    records = mutation_pass.get_records()
    move_bytes, xchg_bytes = _instruction_bytes(register)
    expected_mutated_bytes = xchg_bytes.ljust(len(move_bytes), b"\x90")
    expect(len(records) == 1, f"expected one exact {register.upper()} self-move rewrite, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().split()) == f"mov {register}, {register}"
        and record.metadata["equivalence_replacement_pattern"] == f"xchg {register}, {register}"
        and bytes.fromhex(record.original_bytes) == move_bytes
        and bytes.fromhex(record.mutated_bytes) == expected_mutated_bytes,
        f"rewrite escaped the exact {register.upper()} encoding profile: {record.to_dict()!r}",
    )


@pytest.mark.parametrize(
    ("register", "flags"),
    [(register, flags) for register in _REGISTERS for flags in _INITIAL_FLAGS],
    ids=[f"{register}-{flags}" for register in _REGISTERS for flags in _INITIAL_FLAGS],
)
def test_elf_x86_64_self_move_to_xchg_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, f"{register}-self-move", register, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_self_xchg(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"bounded {register.upper()} self-move was not rewritten: {result!r}")
        _expect_record(mutation_pass, register)
        _, xchg_bytes = _instruction_bytes(register)
        expected_mutated_bytes = xchg_bytes.ljust(_INSTRUCTION_SIZE, b"\x90")
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == expected_mutated_bytes,
            f"rewritten bytes are not exact XCHG {register.upper()}, {register.upper()}",
        )
        move_bytes, _ = _instruction_bytes(register)
        expect(
            original_bytes == move_bytes,
            f"fixture source bytes are not exact MOV {register.upper()}, {register.upper()}",
        )
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "fixture output size changed")
    expect(
        original_output.stdout == mutated_output.stdout, f"MOV→XCHG changed native {register.upper()} or EFLAGS state"
    )
    before_value, before_flags, after_value, after_flags = struct.unpack("<QQQQ", mutated_output.stdout)
    expect(
        (before_value, after_value) == (_REGISTER_VALUE, _REGISTER_VALUE),
        f"{register.upper()} did not retain its exact input value",
    )
    expect(
        (before_flags & _STATUS_FLAGS_MASK) == (flags & _STATUS_FLAGS_MASK),
        "fixture did not establish requested flags",
    )
    expect((before_flags & _STATUS_FLAGS_MASK) == (after_flags & _STATUS_FLAGS_MASK), "XCHG changed status flags")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_self_move_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, f"{register}-self-move-zero", register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_self_xchg(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero self-move changed the ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_self_move_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, f"{register}-self-move-partial", register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_self_xchg(monkeypatch, register)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(len(data) > 1, "self-move rewrite was too short for partial-write injection")
                expect(real_write(address, data[:1]), "could not inject partial self-move write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register.upper()} self-move did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_self_move_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, f"{register}-self-move-validation", register)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_self_xchg(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), f"{register.upper()} self-move did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"xchg {register}, {register}",
        f"validator observed an unrelated rewrite: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ELF image")
