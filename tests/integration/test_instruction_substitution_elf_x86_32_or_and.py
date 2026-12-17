"""Native proof for the bounded ELF x86-32 OR-self to AND-self rewrite."""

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

_STATUS_FLAGS = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7) | (1 << 11)
_BOUNDARY_VALUES = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
_INITIAL_FLAGS = (0x2, 0x3, 0x46, 0x892)
_REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
_REGISTER_CODES = {"eax": 0, "ebx": 3, "ecx": 1, "edx": 2, "esi": 6, "edi": 7}
_LINUX_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
_INSTRUCTION_BYTES = 2
_OBSERVABLE_BYTES = 12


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
    movl $12, %edx
    int $0x80
    movl $1, %eax
    movl $0, %ebx
    int $0x80
.size _start, .-_start

.type compute,@function
compute:
    pushfl
    popl observed+4
    orl %{register}, %{register}
    pushfl
    popl observed+8
    movl %{register}, observed
    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 4
observed: .long 0, 0, 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, value: int, flags: int, register: str = "ecx") -> Path:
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
            "strict_size": True,
            "seed": 20261216,
        }
    )


def _find_or_self(binary: Binary, register: str) -> tuple[int, bytes]:
    compute = next(function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute"))
    for instruction in binary.get_function_disasm(int(compute["addr"])):
        disasm = " ".join(str(instruction.get("disasm", "")).lower().split())
        if disasm == f"or {register}, {register}":
            address, size = int(instruction["addr"]), int(instruction["size"])
            return address, binary.read_bytes(address, size)
    raise AssertionError(f"fixture lacks the exact OR {register.upper()}, {register.upper()} candidate")


def _assert_rewrite(mutation_pass: InstructionSubstitutionPass, register: str) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one OR-self rewrite, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().replace("orl", "or").split()) == f"or {register}, {register}"
        and record.metadata["equivalence_replacement_pattern"] == f"and {register}, {register}"
        and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)) == _INSTRUCTION_BYTES,
        f"rewrite escaped the exact OR {register}, {register} → AND {register}, {register} profile: "
        f"{record.to_dict()!r}",
    )


def _force_or_to_and(monkeypatch: pytest.MonkeyPatch, register: str) -> None:
    replacement = f"and {register}, {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _native_observables(path: Path) -> tuple[int, int, int]:
    result = run_command([path], capture_output=True, timeout=30)
    expect(result.returncode == 0, f"ELF32 fixture exited {result.returncode}: {result.stderr!r}")
    expect(len(result.stdout) == _OBSERVABLE_BYTES, f"expected 12 observable bytes, got {result.stdout!r}")
    value, before_flags, after_flags = struct.unpack("<III", result.stdout)
    return value, before_flags & _STATUS_FLAGS, after_flags & _STATUS_FLAGS


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native ELF x86-32 execution requires Linux x86-64")
@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
@pytest.mark.parametrize("value", _BOUNDARY_VALUES)
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_or_self_to_and_self_preserves_native_values_and_flags(
    tmp_path: Path, value: int, flags: int, register: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-native", value, flags, register)
    before = _native_observables(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass()
        _force_or_to_and(monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    after = _native_observables(binary_path)

    expect(result["mutations_applied"] == 1, f"bounded OR→AND rule was not applied: {result!r}")
    _assert_rewrite(mutation_pass, register)
    expect(before[0] == value, f"fixture did not return its boundary input: {before!r}")
    expect(before == after, f"OR→AND changed result/defined flags: {before!r} -> {after!r}")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native ELF x86-32 execution requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_or_self_to_and_self_probability_zero_is_full_image_noop(tmp_path: Path, register: str) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-noop", 0xFFFFFFFF, 0x892, register)
    original_image = binary_path.read_bytes()
    before = _native_observables(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"probability=0 mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability-zero OR/AND test changed the full ELF image")
    expect(_native_observables(binary_path) == before, "probability-zero OR/AND test changed native behavior")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native ELF x86-32 execution requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_or_self_to_and_self_partial_write_restores_full_image(
    tmp_path: Path, register: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-partial-write", 0x80000000, 0x46, register)
    original_image = binary_path.read_bytes()
    before = _native_observables(binary_path)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        compute = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        target_address, original_instruction = _find_or_self(binary, register)
        target_instruction = next(
            instruction
            for instruction in binary.get_function_disasm(int(compute["addr"]))
            if int(instruction.get("addr", 0)) == target_address
        )
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not partial_writes and address == target_address and data != original_instruction:
                partial_writes.append((address, bytes(data)))
                code = _REGISTER_CODES[register]
                expected = bytes((0x21, 0xC0 | (code << 3) | code))
                expect(data == expected, f"unexpected OR→AND bytes for {register}: {data.hex()}")
                expect(real_write(address, data[:1]), "could not inject partial OR→AND write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass()
        monkeypatch.setattr(
            mutation_pass,
            "_select_candidates",
            lambda _binary, _functions, _arch: [(compute, [target_instruction])],
        )
        _force_or_to_and(monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "OR→AND rewrite did not reach partial-write injection")
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(), f"partial write was retained: {result!r}"
    )
    expect(binary_path.read_bytes() == original_image, "partial OR→AND rollback changed the full ELF image")
    expect(_native_observables(binary_path) == before, "partial OR→AND rollback changed native behavior")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native ELF x86-32 execution requires Linux x86-64")
@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_32_or_self_to_and_self_validator_rejection_restores_full_image(
    tmp_path: Path, register: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-validator-rejection", 1, 0x3, register)
    original_image = binary_path.read_bytes()
    before = _native_observables(binary_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_or_to_and(monkeypatch, register)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "OR→AND rewrite did not reach validator rejection")
    expect(
        validations[0]["metadata"]["equivalence_replacement_pattern"] == f"and {register}, {register}",
        f"validator saw an unrelated rewrite: {validations!r}",
    )
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"rejected rewrite was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full OR/AND ELF image")
    expect(_native_observables(binary_path) == before, "validator rejection changed native OR/AND behavior")
