"""Exact native evidence for ELF i386 ``mov ecx, ecx`` to ``xchg ecx, ecx``."""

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
_INITIAL_FLAGS = (0x2, 0x3, 0x46, 0x892)
_VALUES = (0, 1, 0x80000000, 0xFFFFFFFF)
_REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
_REGISTER_CODES = {"eax": 0, "ebx": 3, "ecx": 1, "edx": 2, "esi": 6, "edi": 7}
_OBSERVABLE_SIZE = 16
_INSTRUCTION_SIZE = 2


def _instruction_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    mov = bytes((0x89, 0xC0 | (code << 3) | code))
    xchg = bytes((0x90,)) if register == "eax" else bytes((0x87, 0xC0 | (code << 3) | code))
    return mov, xchg


def _assembly(value: int, flags: int, register: str) -> str:
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movl ${value:#x}, %{register}
    pushl ${flags:#x}
    popfl
    call compute
    movl $4, %eax
    movl $1, %ebx
    movl $observed, %ecx
    movl ${_OBSERVABLE_SIZE}, %edx
    int $0x80
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
.size _start, .-_start

.type compute,@function
compute:
    pushfl
    popl observed+4
    movl %{register}, observed
    movl %{register}, %{register}
    pushfl
    popl observed+12
    movl %{register}, observed+8
    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 4
observed: .long 0, 0, 0, 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(
    tmp_path: Path, name: str, register: str = "ecx", value: int = 0x89ABCDEF, flags: int = 0x892
) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        pytest.skip("clang or gcc is required for ELF x86-32 native fixtures")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    linker_flags = ["-fuse-ld=lld"] if platform.system() == "Darwin" else []
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(value, flags, register), encoding="ascii")
    run_command(
        [
            compiler,
            *target_flags,
            *linker_flags,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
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


def _candidate(binary: Binary, register: str) -> tuple[dict[str, Any], int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        item
        for item in instructions
        if " ".join(str(item.get("disasm", "")).lower().replace("movl", "mov").split()) == f"mov {register}, {register}"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original_bytes = binary.read_bytes(address, size)
    move_bytes, _ = _instruction_bytes(register)
    expect(size == _INSTRUCTION_SIZE and original_bytes == move_bytes, f"unexpected source encoding: {candidate!r}")
    return candidate, function_address, original_bytes


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    candidate, function_address, original_bytes = _candidate(binary, register)
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: [candidate] if address == function_address else [],
    )
    return int(candidate["addr"]), original_bytes


def _force_self_xchg(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"xchg {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _assert_record(mutation_pass: InstructionSubstitutionPass, register: str) -> None:
    records = mutation_pass.get_records()
    move_bytes, xchg_bytes = _instruction_bytes(register)
    expected_xchg = xchg_bytes.ljust(_INSTRUCTION_SIZE, b"\x90")
    expect(len(records) == 1, f"expected one exact {register.upper()} self-move rewrite, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("movl", "mov").split())
    expect(
        original == f"mov {register}, {register}"
        and record.metadata["equivalence_replacement_pattern"] == f"xchg {register}, {register}"
        and bytes.fromhex(record.original_bytes) == move_bytes
        and bytes.fromhex(record.mutated_bytes) == expected_xchg,
        f"rewrite escaped the exact {register.upper()} encoding profile: {record.to_dict()!r}",
    )


def _require_native() -> None:
    if not _LINUX_X86_64:
        pytest.skip("native ELF x86-32 execution requires a Linux x86-64 runner")


@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
@pytest.mark.parametrize("value", _VALUES)
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_self_move_to_xchg_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, f"{register}-self-move", register, value, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_self_xchg(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"bounded {register.upper()} self-move was not rewritten: {result!r}")
        _assert_record(mutation_pass, register)
        _, xchg_bytes = _instruction_bytes(register)
        expected_xchg = xchg_bytes.ljust(_INSTRUCTION_SIZE, b"\x90")
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == expected_xchg,
            f"rewritten bytes are not exact XCHG {register.upper()}, {register.upper()} site bytes",
        )
        expect(original_bytes == _instruction_bytes(register)[0], f"fixture source bytes are not exact MOV {register}")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "fixture output size changed")
    expect(
        original_output.stdout == mutated_output.stdout, f"MOV→XCHG changed native {register.upper()} or EFLAGS state"
    )
    before_register, before_flags, after_register, after_flags = struct.unpack("<IIII", mutated_output.stdout)
    expect(
        (before_register, after_register) == (value, value), f"{register.upper()} did not retain its exact input value"
    )
    expect((before_flags & 0xCD5) == (flags & 0xCD5), "fixture did not establish the requested status flags")
    expect((before_flags & 0xCD5) == (after_flags & 0xCD5), "XCHG changed status flags")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_self_move_probability_zero_is_full_image_noop(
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
def test_elf_x86_32_self_move_partial_write_restores_full_image(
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
def test_elf_x86_32_self_move_validator_rejection_restores_full_image(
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
