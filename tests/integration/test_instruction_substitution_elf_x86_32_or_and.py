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
_LINUX_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
_INSTRUCTION_BYTES = 2
_OBSERVABLE_BYTES = 12


def _assembly(value: int, flags: int) -> str:
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movl ${value:#x}, %ecx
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
    popl %esi
    orl %ecx, %ecx
    pushfl
    popl %edi
    movl %ecx, observed
    movl %esi, observed+4
    movl %edi, observed+8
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


def _build_fixture(tmp_path: Path, name: str, value: int, flags: int) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        pytest.skip("clang or gcc is required for ELF x86-32 native fixtures")
    target_flags = ["-target", "i386-linux-gnu"] if Path(compiler).name == "clang" else ["-m32"]
    linker_flags = ["-fuse-ld=lld"] if platform.system() == "Darwin" else []
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(value, flags), encoding="ascii")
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


def _find_or_self(binary: Binary) -> tuple[int, bytes]:
    compute = next(function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute"))
    for instruction in binary.get_function_disasm(int(compute["addr"])):
        disasm = " ".join(str(instruction.get("disasm", "")).lower().split())
        if disasm == "or ecx, ecx":
            address, size = int(instruction["addr"]), int(instruction["size"])
            return address, binary.read_bytes(address, size)
    raise AssertionError("fixture lacks the exact OR ECX, ECX candidate")


def _assert_rewrite(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one OR-self rewrite, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().replace("orl", "or").split()) == "or ecx, ecx"
        and record.metadata["equivalence_replacement_pattern"] == "and ecx, ecx"
        and len(bytes.fromhex(record.original_bytes)) == len(bytes.fromhex(record.mutated_bytes)) == _INSTRUCTION_BYTES,
        f"rewrite escaped the exact OR ECX, ECX → AND ECX, ECX profile: {record.to_dict()!r}",
    )


def _force_or_to_and(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "and ecx, ecx"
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
@pytest.mark.parametrize("value", _BOUNDARY_VALUES)
@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
def test_elf_x86_32_or_self_to_and_self_preserves_native_values_and_flags(
    tmp_path: Path, value: int, flags: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-native", value, flags)
    before = _native_observables(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass()
        _force_or_to_and(monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    after = _native_observables(binary_path)

    expect(result["mutations_applied"] == 1, f"bounded OR→AND rule was not applied: {result!r}")
    _assert_rewrite(mutation_pass)
    expect(before[0] == value, f"fixture did not return its boundary input: {before!r}")
    expect(before == after, f"OR→AND changed result/defined flags: {before!r} -> {after!r}")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native ELF x86-32 execution requires Linux x86-64")
def test_elf_x86_32_or_self_to_and_self_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-noop", 0xFFFFFFFF, 0x892)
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
def test_elf_x86_32_or_self_to_and_self_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-partial-write", 0x80000000, 0x46)
    original_image = binary_path.read_bytes()
    before = _native_observables(binary_path)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target_address, original_instruction = _find_or_self(binary)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not partial_writes and address == target_address and data != original_instruction:
                partial_writes.append((address, bytes(data)))
                expect(data == bytes.fromhex("21c9"), f"unexpected OR→AND bytes: {data.hex()}")
                expect(real_write(address, data[:1]), "could not inject partial OR→AND write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass()
        _force_or_to_and(monkeypatch)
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
def test_elf_x86_32_or_self_to_and_self_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "or-and-validator-rejection", 1, 0x3)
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
    _force_or_to_and(monkeypatch)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "OR→AND rewrite did not reach validator rejection")
    expect(
        validations[0]["metadata"]["equivalence_replacement_pattern"] == "and ecx, ecx",
        f"validator saw an unrelated rewrite: {validations!r}",
    )
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"rejected rewrite was retained: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full OR/AND ELF image")
    expect(_native_observables(binary_path) == before, "validator rejection changed native OR/AND behavior")
