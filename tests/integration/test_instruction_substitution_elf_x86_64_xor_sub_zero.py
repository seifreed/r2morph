"""Native evidence for bounded ELF x86-64 XOR/SUB zero substitutions."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_LINUX_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
_REGISTERS = (
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rbp",
    "rsi",
    "rdi",
    *(f"r{index}" for index in range(8, 16)),
)
_VALUES = (
    pytest.param(0, id="zero"),
    pytest.param(1, id="one"),
    pytest.param(0x8000000000000000, id="sign-bit"),
    pytest.param(0xFFFFFFFFFFFFFFFF, id="all-ones"),
)
_OUTPUT_SIZE = 13


def _xor_bytes(register: str, *, subtract: bool = False) -> bytes:
    code = (
        int(register[1:])
        if register.startswith("r") and register[1:].isdigit()
        else {
            "rax": 0,
            "rbx": 3,
            "rcx": 1,
            "rdx": 2,
            "rbp": 5,
            "rsi": 6,
            "rdi": 7,
        }[register]
    )
    low = code & 7
    rex = 0x4D if code & 0x08 else 0x48
    modrm = 0xC0 | (low << 3) | low
    return bytes((rex, 0x29 if subtract else 0x31, modrm))


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(value: int, register: str) -> str:
    xor = ", ".join(f"0x{byte:02x}" for byte in _xor_bytes(register))
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movabs ${value:#x}, %{register}
    call compute
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov ${_OUTPUT_SIZE}, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.type compute,@function
compute:
    .byte {xor}
    mov %{register}, observed(%rip)
    setc observed+8(%rip)
    setp observed+9(%rip)
    setz observed+10(%rip)
    sets observed+11(%rip)
    seto observed+12(%rip)
    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 8
observed: .zero {_OUTPUT_SIZE}
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, value: int, register: str) -> Path:
    compiler = _require_native()
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(value, register), encoding="ascii")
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
            "seed": 20261216,
        }
    )


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    candidate = next(
        item
        for item in binary.get_function_disasm(function_address)
        if " ".join(str(item.get("disasm", "")).lower().split()) == f"xor {register}, {register}"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original = binary.read_bytes(address, size)
    expect(
        size == len(_xor_bytes(register)) and original == _xor_bytes(register),
        f"unexpected XOR encoding: {candidate!r}",
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    return address, original


def _force_sub(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"sub {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


@pytest.mark.parametrize("register", _REGISTERS)
@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_xor_self_to_sub_self_preserves_native_output_and_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int
) -> None:
    binary_path = _build_fixture(tmp_path, f"xor-sub-zero-{register}-{value:x}", value, register)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"XOR-to-SUB was not applied to {register}: {result!r}")
        expected = _xor_bytes(register, subtract=True)
        records = mutation_pass.get_records()
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == f"sub {register}, {register}"
            and bytes.fromhex(records[0].original_bytes) == original == _xor_bytes(register)
            and bytes.fromhex(records[0].mutated_bytes) == expected,
            f"unexpected XOR/SUB rewrite record: {records!r}",
        )
        expect(binary.read_bytes(address, len(expected)) == expected, f"wrong SUB bytes for {register}")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(original_output.stdout == mutated_output.stdout, f"XOR-to-SUB changed {register} result or defined flags")
    expect(len(mutated_output.stdout) == _OUTPUT_SIZE, "fixture result has an unexpected size")
    expect(mutated_output.stdout[:8] == bytes(8), f"XOR/SUB did not zero {register}")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_xor_self_to_sub_self_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"xor-sub-zero-{register}-zero", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"probability-zero {register} rewrite changed ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_xor_self_to_sub_self_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"xor-sub-zero-{register}-partial", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_sub(monkeypatch, register)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(real_write(address, data[:1]), f"could not inject partial {register} XOR/SUB write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register} XOR/SUB did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"partial-write rollback changed {register} ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_xor_self_to_sub_self_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"xor-sub-zero-{register}-validation", 1, register)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), f"{register} XOR/SUB did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"sub {register}, {register}",
        validation_calls,
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed {register} ELF image")
