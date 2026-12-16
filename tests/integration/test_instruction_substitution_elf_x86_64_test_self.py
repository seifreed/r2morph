"""Native parity and transaction evidence for x86-64 TEST/OR self-equivalence."""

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
_FLAGS = (0x2, 0x3, 0x46, 0x892)
_VALUES = (0, 1, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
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
_REGISTER_MASK = 0xFFFFFFFFFFFFFFFF
_STATUS_FLAGS_MASK = 0xCD5
_DEFINED_TEST_FLAGS_MASK = 0xCC5
_INSTRUCTION_SIZE = 3


def _instruction_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    rex = 0x4D if code & 0x08 else 0x48
    modrm = 0xC0 | ((code & 7) << 3) | (code & 7)
    return bytes((rex, 0x85, modrm)), bytes((rex, 0x09, modrm))


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(register: str, value: int, flags: int) -> str:
    scratch = "r10" if register == "r11" else "r11"
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movabs ${value:#x}, %{register}
    pushq ${flags:#x}
    popfq
    call compute
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $32, %edx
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
    test %{register}, %{register}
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


def _build_fixture(tmp_path: Path, register: str, value: int, flags: int) -> Path:
    compiler = _require_native()
    source, binary = tmp_path / "fixture.S", tmp_path / "fixture"
    source.write_text(_assembly(register, value, flags), encoding="ascii")
    run_command(
        [compiler, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", "-x", "assembler", "-o", binary, source],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return binary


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
        if " ".join(str(item.get("disasm", "")).lower().split()) == f"test {register}, {register}"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original = binary.read_bytes(address, size)
    expected, _ = _instruction_bytes(register)
    expect(
        size == _INSTRUCTION_SIZE and original == expected,
        f"unexpected TEST encoding for {register}: {candidate!r}",
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda requested: [candidate] if requested == function_address else [],
    )
    return address, original


def _force_or(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"or {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _expect_record(mutation_pass: InstructionSubstitutionPass, register: str) -> None:
    records = mutation_pass.get_records()
    original, replacement = _instruction_bytes(register)
    expect(len(records) == 1, f"expected one {register.upper()} TEST-to-OR record, got {records!r}")
    record = records[0]
    expect(
        record.metadata["equivalence_replacement_pattern"] == f"or {register}, {register}"
        and bytes.fromhex(record.original_bytes) == original
        and bytes.fromhex(record.mutated_bytes) == replacement,
        f"unexpected {register.upper()} TEST-to-OR record: {record.to_dict()!r}",
    )


@pytest.mark.parametrize(
    ("register", "value", "flags"),
    [(register, value, flags) for register in _REGISTERS for value in _VALUES for flags in _FLAGS],
    ids=[f"{register}-{value:x}-{flags:x}" for register in _REGISTERS for value in _VALUES for flags in _FLAGS],
)
def test_elf_x86_64_test_self_to_or_self_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, register, value, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_or(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"{register.upper()} TEST was not rewritten: {result!r}")
        _expect_record(mutation_pass, register)
        _, expected_bytes = _instruction_bytes(register)
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == expected_bytes,
            f"unexpected OR bytes for {register.upper()}",
        )
        expect(original_bytes == _instruction_bytes(register)[0], f"unexpected TEST bytes for {register.upper()}")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "native fixture did not exit successfully")
    original_state = struct.unpack("<QQQQ", original_output.stdout)
    mutated_state = struct.unpack("<QQQQ", mutated_output.stdout)
    expect(
        original_state[0] == mutated_state[0] == value & _REGISTER_MASK
        and original_state[2] == mutated_state[2] == value & _REGISTER_MASK,
        f"TEST-to-OR changed {register.upper()}",
    )
    expect(
        original_state[1] & _STATUS_FLAGS_MASK == mutated_state[1] & _STATUS_FLAGS_MASK == flags & _STATUS_FLAGS_MASK,
        "fixture did not establish requested initial flags",
    )
    expect(
        original_state[3] & _DEFINED_TEST_FLAGS_MASK == mutated_state[3] & _DEFINED_TEST_FLAGS_MASK,
        "TEST-to-OR changed architecturally defined result flags",
    )


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_test_self_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, register, 1, _FLAGS[0])
    original = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_or(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original, "probability-zero TEST-to-OR changed the image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_test_self_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, register, 1, _FLAGS[0])
    original = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_or(monkeypatch, register)
    partial_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_seen
            if not partial_seen and data != binary.read_bytes(address, len(data)):
                partial_seen = True
                real_write(address, data[:-1])
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_seen, f"{register.upper()} TEST-to-OR did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original, "partial-write rollback changed the ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_test_self_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, register, 1, _FLAGS[0])
    original = binary_path.read_bytes()
    calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_or(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(calls), f"{register.upper()} TEST-to-OR did not reach validation")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original, "validation rollback changed the ELF image")
