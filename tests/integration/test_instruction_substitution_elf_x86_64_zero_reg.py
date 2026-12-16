"""Native evidence for bounded ELF x86-64 MOV-zero instruction substitutions."""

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
_OUTPUT_SIZE = 8
_LIVE_FLAGS_OUTPUT_SIZE = 9
_MOV_SIZE = 7
_NOP_PADDING_SIZE = 4


def _register_code(register: str) -> int:
    return (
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


def _mov_zero_bytes(register: str) -> bytes:
    code = _register_code(register)
    rex = 0x49 if code & 0x08 else 0x48
    return bytes((rex, 0xC7, 0xC0 | (code & 7), 0, 0, 0, 0))


def _xor_bytes(register: str) -> bytes:
    code = _register_code(register)
    rex = 0x4D if code & 0x08 else 0x48
    low = code & 7
    return bytes((rex, 0x31, 0xC0 | (low << 3) | low))


def _sub_bytes(register: str) -> bytes:
    code = _register_code(register)
    rex = 0x4D if code & 0x08 else 0x48
    low = code & 7
    return bytes((rex, 0x29, 0xC0 | (low << 3) | low))


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(value: int, register: str, *, flags_live: bool = False) -> str:
    source = ", ".join(f"0x{byte:02x}" for byte in _mov_zero_bytes(register))
    flag_setup = f"    cmp $2, %{register}\n" if flags_live else ""
    flag_observe = (
        "    jne .Lflag_nonzero\n"
        "    movb $1, observed+8(%rip)\n"
        "    jmp .Lflag_done\n"
        ".Lflag_nonzero:\n"
        "    movb $0, observed+8(%rip)\n"
        ".Lflag_done:\n"
        if flags_live
        else ""
    )
    output_size = _LIVE_FLAGS_OUTPUT_SIZE if flags_live else _OUTPUT_SIZE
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
    mov ${output_size}, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.type compute,@function
compute:
{flag_setup}    .byte {source}
    mov %{register}, observed(%rip)
{flag_observe}    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 8
observed: .zero {_LIVE_FLAGS_OUTPUT_SIZE}
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, value: int, register: str, *, flags_live: bool = False) -> Path:
    compiler = _require_native()
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(value, register, flags_live=flags_live), encoding="ascii")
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
        if " ".join(str(item.get("disasm", "")).lower().split()) == f"mov {register}, 0"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original = binary.read_bytes(address, size)
    expect(size == _MOV_SIZE and original == _mov_zero_bytes(register), f"unexpected MOV-zero encoding: {candidate!r}")
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    return address, original


def _force_xor(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"xor {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _force_sub(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"sub {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


@pytest.mark.parametrize("register", _REGISTERS)
@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_mov_zero_to_xor_preserves_native_result_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-{register}-{value:x}", value, register)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_xor(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        replacement = _xor_bytes(register) + b"\x90" * _NOP_PADDING_SIZE
        records = mutation_pass.get_records()
        expect(result["mutations_applied"] == 1, f"MOV-zero to XOR was not applied: {result!r}")
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == f"xor {register}, {register}"
            and bytes.fromhex(records[0].original_bytes) == original == _mov_zero_bytes(register)
            and bytes.fromhex(records[0].mutated_bytes) == replacement
            and records[0].metadata["nop_fill_size"] == _NOP_PADDING_SIZE,
            f"unexpected MOV-zero rewrite record: {records!r}",
        )
        expect(binary.read_bytes(address, len(original)) == replacement, f"wrong XOR/NOP bytes for {register}")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(original_output.stdout == mutated_output.stdout, f"MOV-zero to XOR changed {register} output")
    expect(mutated_output.stdout == bytes(_OUTPUT_SIZE), f"MOV-zero to XOR did not zero {register}")


@pytest.mark.parametrize("register", _REGISTERS)
@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_mov_zero_to_sub_preserves_native_result_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-sub-{register}-{value:x}", value, register)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        replacement = _sub_bytes(register) + b"\x90" * _NOP_PADDING_SIZE
        records = mutation_pass.get_records()
        expect(result["mutations_applied"] == 1, f"MOV-zero to SUB was not applied: {result!r}")
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == f"sub {register}, {register}"
            and bytes.fromhex(records[0].original_bytes) == original == _mov_zero_bytes(register)
            and bytes.fromhex(records[0].mutated_bytes) == replacement
            and records[0].metadata["nop_fill_size"] == _NOP_PADDING_SIZE,
            f"unexpected MOV-zero to SUB record: {records!r}",
        )
        expect(binary.read_bytes(address, len(original)) == replacement, f"wrong SUB/NOP bytes for {register}")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(
        original_output.stdout == mutated_output.stdout == bytes(_OUTPUT_SIZE), f"MOV-zero to SUB changed {register}"
    )


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_sub_with_live_flags_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-sub-{register}-live-flags", 1, register, flags_live=True)
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"live-flags {register} MOV-to-SUB changed the ELF image")
    expect(original_output.stdout == mutated_output.stdout, f"live-flags {register} MOV-to-SUB changed observables")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_sub_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-sub-{register}-probability-zero", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_sub(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"probability-zero {register} MOV-to-SUB changed ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_sub_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-sub-{register}-partial-write", 1, register)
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
                expect(real_write(address, data[:1]), f"could not inject partial {register} MOV-to-SUB write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register} MOV-to-SUB rewrite did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"partial-write rollback changed {register} MOV-to-SUB image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_sub_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-sub-{register}-validation", 1, register)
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
    expect(bool(validation_calls), f"{register} MOV-to-SUB rewrite did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"sub {register}, {register}",
        validation_calls,
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed {register} MOV-to-SUB image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_with_live_flags_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-{register}-live-flags", 1, register, flags_live=True)
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_xor(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"live-flags {register} rewrite changed the ELF image")
    expect(original_output.stdout == mutated_output.stdout, f"live-flags {register} no-op changed observables")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-{register}-probability-zero", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_xor(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"probability-zero {register} rewrite changed ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-{register}-partial-write", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_xor(monkeypatch, register)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(real_write(address, data[:1]), f"could not inject partial {register} MOV-zero write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register} MOV-zero rewrite did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"partial-write rollback changed {register} ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_mov_zero_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"mov-zero-{register}-validation", 1, register)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_xor(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), f"{register} MOV-zero rewrite did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"xor {register}, {register}",
        validation_calls,
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed {register} ELF image")
