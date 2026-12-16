"""Exact native evidence for ELF x86-64 SHL-by-one to ADD-self expansion."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_SHL_BYTES = bytes.fromhex("48 c1 e7 01")
_ADD_NOP_BYTES = bytes.fromhex("48 01 ff 90")
_DEFINED_FLAGS_MASK = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7) | (1 << 11)
_UINT64_MASK = (1 << 64) - 1
_INPUT_VALUES = (0, 1, 0x4000000000000000, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF)
_OUTPUT_SIZE = len(_INPUT_VALUES) * 16
_EXPECTED_EXIT_CODE = 0
_REGISTER_CODES = {
    "rax": 0,
    "rcx": 1,
    "rdx": 2,
    "rbx": 3,
    "rbp": 5,
    "rsi": 6,
    "rdi": 7,
    "r8": 8,
    "r9": 9,
    "r10": 10,
    "r11": 11,
    "r12": 12,
    "r13": 13,
    "r14": 14,
    "r15": 15,
}
_SHL_ADD_REGISTERS = ("rcx", "rdx", "rbx", "rbp", "rsi", "r8", "r9", "r10", "r11", "r15")


def _require_native_x86_64_linux() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("this exact expansion profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 C/assembler compiler is required")
    return compiler


def _instruction_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    low = code & 7
    extended = code >> 3
    shift = bytes((0x48 | extended, 0xC1, 0xE0 | low, 1))
    add = bytes((0x48 | (extended << 2) | extended, 0x01, 0xC0 | (low << 3) | low, 0x90))
    return shift, add


def _build_fixture(tmp_path: Path, register: str = "rdi") -> Path:
    compiler = _require_native_x86_64_linux()
    source = tmp_path / f"elf_x86_64_shl_add_{register}_profile.S"
    values = ", ".join(f"0x{value:016x}" for value in _INPUT_VALUES)
    shift_bytes, _ = _instruction_bytes(register)
    source.write_text(
        ".section .text\n"
        ".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    lea inputs(%rip), %r12\n"
        "    lea results(%rip), %r13\n"
        f"    mov ${len(_INPUT_VALUES)}, %r14d\n"
        ".Lcase_loop:\n"
        f"    mov (%r12), %{register}\n"
        "    call transform\n"
        f"    mov %{register}, 0(%r13)\n"
        f"    and $0x{_DEFINED_FLAGS_MASK:x}, %rax\n"
        "    mov %rax, 8(%r13)\n"
        "    add $8, %r12\n"
        "    add $16, %r13\n"
        "    dec %r14d\n"
        "    jne .Lcase_loop\n"
        "    mov $1, %rax\n"
        "    mov $1, %rdi\n"
        "    lea results(%rip), %rsi\n"
        f"    mov ${_OUTPUT_SIZE}, %rdx\n"
        "    syscall\n"
        f"    mov ${_EXPECTED_EXIT_CODE}, %rdi\n"
        "    mov $60, %rax\n"
        "    syscall\n"
        ".size _start, .-_start\n"
        ".global transform\n"
        ".type transform,@function\n"
        "transform:\n"
        f"    .byte {', '.join(str(byte) for byte in shift_bytes)}\n"
        "    pushfq\n"
        "    pop %rax\n"
        "    .rept 16\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size transform, .-transform\n"
        ".section .rodata\n"
        ".p2align 3\n"
        "inputs:\n"
        f"    .quad {values}\n"
        ".section .bss\n"
        ".p2align 3\n"
        "results:\n"
        f"    .zero {_OUTPUT_SIZE}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "elf_x86_64_shl_add_profile"
    run_command(
        [
            compiler,
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _run(binary_path: Path) -> tuple[int, bytes, bytes]:
    result = run_command([binary_path], timeout=30)
    return result.returncode, result.stdout, result.stderr


def _expected_defined_flags(value: int) -> int:
    result = (value << 1) & _UINT64_MASK
    carry = (value >> 63) & 1
    overflow = ((result >> 63) & 1) ^ carry
    sign = (result >> 63) & 1
    zero = int(result == 0)
    parity = int((result & 0xFF).bit_count() % 2 == 0)
    return carry | (parity << 2) | (zero << 6) | (sign << 7) | (overflow << 11)


def _mutate(binary_path: Path) -> tuple[InstructionExpansionPass, dict[str, object]]:
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261217}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    return mutation_pass, result


def _assert_exact_record(mutation_pass: InstructionExpansionPass, register: str = "rdi") -> None:
    shift_bytes, add_nop_bytes = _instruction_bytes(register)
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected exactly one SHL expansion: {records!r}")
    record = records[0]
    expect(record.original_bytes.lower() == shift_bytes.hex(), f"unexpected original encoding: {record.original_bytes}")
    expect(
        record.mutated_bytes.lower() == add_nop_bytes.hex(),
        f"unexpected ADD plus NOP encoding: {record.mutated_bytes}",
    )
    expect(record.original_disasm.lower().startswith(f"shl {register},"), record.original_disasm)
    expect(record.mutated_disasm.lower() == f"add {register}, {register}", record.mutated_disasm)


@pytest.mark.integration
def test_elf_x86_64_shl_rdi_to_add_rdi_preserves_defined_flags_and_results(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original = _run(binary_path)
    expect(original[0] == _EXPECTED_EXIT_CODE and len(original[1]) == _OUTPUT_SIZE, f"bad baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    expect(result.get("mutations_applied") == 1, f"SHL candidate was not expanded: {result!r}")
    _assert_exact_record(mutation_pass)
    mutated = _run(binary_path)
    expect(
        (mutated[0], mutated[1], mutated[2]) == original,
        "SHL-to-ADD changed the result or architecturally defined flags "
        f"(CF/PF/ZF/SF/OF; AF is undefined for SHL): {original!r} != {mutated!r}",
    )
    observed = struct.unpack(f"<{len(_INPUT_VALUES) * 2}Q", mutated[1])
    values_and_flags = tuple(zip(observed[::2], observed[1::2], strict=True))
    expected = tuple(((value << 1) & _UINT64_MASK, _expected_defined_flags(value)) for value in _INPUT_VALUES)
    expect(
        values_and_flags == expected, f"unexpected native arithmetic/flag state: {values_and_flags!r} != {expected!r}"
    )


@pytest.mark.integration
@pytest.mark.parametrize("register", _SHL_ADD_REGISTERS, ids=_SHL_ADD_REGISTERS)
def test_elf_x86_64_shl_gpr_to_add_preserves_defined_flags_and_results(tmp_path: Path, register: str) -> None:
    binary_path = _build_fixture(tmp_path, register)
    original = _run(binary_path)
    expect(original[0] == _EXPECTED_EXIT_CODE and len(original[1]) == _OUTPUT_SIZE, f"bad baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    expect(result.get("mutations_applied") == 1, f"SHL candidate was not expanded: {result!r}")
    _assert_exact_record(mutation_pass, register)
    mutated = _run(binary_path)
    expect(
        (mutated[0], mutated[1], mutated[2]) == original,
        f"SHL-to-ADD changed {register} result or defined flags: {original!r} != {mutated!r}",
    )
    observed = struct.unpack(f"<{len(_INPUT_VALUES) * 2}Q", mutated[1])
    values_and_flags = tuple(zip(observed[::2], observed[1::2], strict=True))
    expected = tuple(((value << 1) & _UINT64_MASK, _expected_defined_flags(value)) for value in _INPUT_VALUES)
    expect(values_and_flags == expected, f"unexpected {register} arithmetic/flag state: {values_and_flags!r}")


@pytest.mark.integration
def test_elf_x86_64_shl_rdi_to_add_rdi_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 20261217}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0, f"probability=0 expanded SHL: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained SHL expansion records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full ELF image")
    expect(_run(binary_path) == original, "probability=0 changed native result/flags")


@pytest.mark.integration
def test_elf_x86_64_shl_rdi_to_add_rdi_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261217}
    )
    target_addresses: set[int] = set()
    injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target_addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if bytes.fromhex(str(instruction.get("bytes", ""))) == _SHL_BYTES
        }
        expect(target_addresses, "fixture disassembly did not expose the exact SHL encoding")
        original_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal injected
            if address in target_addresses and not injected:
                expect(data == _ADD_NOP_BYTES[:3], f"unexpected replacement bytes: {data.hex()}")
                injected = True
                expect(original_write(address, data[:2]), "could not write changed SHL prefix")
                expect(binary.read_bytes(address, 2) == _ADD_NOP_BYTES[:2], "partial prefix did not change bytes")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "SHL expansion did not reach the partial-write injection")
    expect(result.get("mutations_applied") == 0, f"partial SHL write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial SHL write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial SHL write did not restore the complete ELF image")
    expect(_run(binary_path) == original, "partial SHL rollback changed native result/flags")


@pytest.mark.integration
def test_elf_x86_64_shl_rdi_to_add_rdi_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original = _run(original_path)
    session = MorphSession(tmp_path / "elf-x86-64-shl-add-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261217}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("mutations_applied") == 0, f"validator-rejected SHL was counted: {result!r}")
    expect(len(validation_calls) == 1, f"SHL candidate did not reach validator exactly once: {validation_calls!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained SHL expansion records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the complete ELF image")
    expect(_run(working_path) == original, "validator rollback changed native result/flags")
    expect(session.cleanup(), "SHL validation session cleanup failed")
