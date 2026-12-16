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
_ECX_VALUES = (0, 1, 0x80000000, 0xFFFFFFFF)
_OBSERVABLE_SIZE = 16
_INSTRUCTION_SIZE = 2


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
    movl ${_OBSERVABLE_SIZE}, %edx
    int $0x80
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
.size _start, .-_start

.type compute,@function
compute:
    pushfl
    popl %esi
    movl %ecx, observed
    movl %esi, observed+4
    movl %ecx, %ecx
    pushfl
    popl %esi
    movl %ecx, observed+8
    movl %esi, observed+12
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


def _build_fixture(tmp_path: Path, name: str, value: int = 0x89ABCDEF, flags: int = 0x892) -> Path:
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


def _candidate(binary: Binary) -> tuple[dict[str, Any], int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        item
        for item in instructions
        if " ".join(str(item.get("disasm", "")).lower().replace("movl", "mov").split()) == "mov ecx, ecx"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original_bytes = binary.read_bytes(address, size)
    expect(
        size == _INSTRUCTION_SIZE and original_bytes == b"\x89\xc9",
        f"unexpected source encoding: {candidate!r} {original_bytes.hex()}",
    )
    return candidate, function_address, original_bytes


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    candidate, function_address, original_bytes = _candidate(binary)
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda address: [candidate] if address == function_address else [],
    )
    return int(candidate["addr"]), original_bytes


def _force_ecx_xchg(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "xchg ecx, ecx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _assert_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact ECX self-move rewrite, got {records!r}")
    record = records[0]
    original = " ".join(record.original_disasm.lower().replace("movl", "mov").split())
    expect(
        original == "mov ecx, ecx"
        and record.metadata["equivalence_replacement_pattern"] == "xchg ecx, ecx"
        and bytes.fromhex(record.original_bytes) == b"\x89\xc9"
        and bytes.fromhex(record.mutated_bytes) == b"\x87\xc9",
        f"rewrite escaped the exact ECX encoding profile: {record.to_dict()!r}",
    )


def _require_native() -> None:
    if not _LINUX_X86_64:
        pytest.skip("native ELF x86-32 execution requires a Linux x86-64 runner")


@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
@pytest.mark.parametrize("value", _ECX_VALUES)
def test_elf_x86_32_ecx_self_move_to_xchg_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "ecx-self-move", value, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_ecx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"bounded ECX self-move was not rewritten: {result!r}")
        _assert_record(mutation_pass)
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == b"\x87\xc9",
            "rewritten bytes are not exact XCHG ECX, ECX",
        )
        expect(original_bytes == b"\x89\xc9", "fixture source bytes are not exact MOV ECX, ECX")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "fixture output size changed")
    expect(original_output.stdout == mutated_output.stdout, "MOV→XCHG changed native ECX or EFLAGS state")
    before_ecx, before_flags, after_ecx, after_flags = struct.unpack("<IIII", mutated_output.stdout)
    expect((before_ecx, after_ecx) == (value, value), "ECX did not retain its exact input value")
    expect((before_flags & 0xCD5) == (flags & 0xCD5), "fixture did not establish the requested status flags")
    expect((before_flags & 0xCD5) == (after_flags & 0xCD5), "XCHG changed status flags")


def test_elf_x86_32_ecx_self_move_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "ecx-self-move-zero")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_ecx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero self-move changed the ELF image")


def test_elf_x86_32_ecx_self_move_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "ecx-self-move-partial")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_ecx_xchg(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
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
    expect(partial_write_seen, "ECX self-move did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the ELF image")


def test_elf_x86_32_ecx_self_move_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "ecx-self-move-validation")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_ecx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), "ECX self-move did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "xchg ecx, ecx",
        f"validator observed an unrelated rewrite: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ELF image")
