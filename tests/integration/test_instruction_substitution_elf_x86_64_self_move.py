"""Exact native evidence for ELF x86-64 ``mov rbx, rbx`` to ``xchg rbx, rbx``."""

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
_RBX_VALUE = 0x89ABCDEF01234567
_OBSERVABLE_SIZE = 32
_INSTRUCTION_SIZE = 3
_MOV_RBX_RBX = bytes.fromhex("48 89 db")
_XCHG_RBX_RBX = bytes.fromhex("48 87 db")


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(flags: int) -> str:
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movabs ${_RBX_VALUE:#x}, %rbx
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
    pop %r10
    mov %rbx, observed(%rip)
    mov %r10, observed+8(%rip)
    mov %rbx, %rbx
    pushfq
    pop %r10
    mov %rbx, observed+16(%rip)
    mov %r10, observed+24(%rip)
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


def _build_fixture(tmp_path: Path, name: str, flags: int = 0x892) -> Path:
    compiler = _require_native()
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(_assembly(flags), encoding="ascii")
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
            "strict_size": True,
            "seed": 20261216,
        }
    )


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(
        item for item in instructions if " ".join(str(item.get("disasm", "")).lower().split()) == "mov rbx, rbx"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original_bytes = binary.read_bytes(address, size)
    expect(size == _INSTRUCTION_SIZE and original_bytes == _MOV_RBX_RBX, f"unexpected source encoding: {candidate!r}")
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda requested: [candidate] if requested == function_address else [],
    )
    return address, original_bytes


def _force_rbx_xchg(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = "xchg rbx, rbx"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


def _expect_record(mutation_pass: InstructionSubstitutionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected one exact RBX self-move rewrite, got {records!r}")
    record = records[0]
    expect(
        " ".join(record.original_disasm.lower().split()) == "mov rbx, rbx"
        and record.metadata["equivalence_replacement_pattern"] == "xchg rbx, rbx"
        and bytes.fromhex(record.original_bytes) == _MOV_RBX_RBX
        and bytes.fromhex(record.mutated_bytes) == _XCHG_RBX_RBX,
        f"rewrite escaped the exact RBX encoding profile: {record.to_dict()!r}",
    )


@pytest.mark.parametrize("flags", _INITIAL_FLAGS)
def test_elf_x86_64_rbx_self_move_to_xchg_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flags: int
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "rbx-self-move", flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_rbx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes = _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"bounded RBX self-move was not rewritten: {result!r}")
        _expect_record(mutation_pass)
        expect(
            binary.read_bytes(address, _INSTRUCTION_SIZE) == _XCHG_RBX_RBX,
            "rewritten bytes are not exact XCHG RBX, RBX",
        )
        expect(original_bytes == _MOV_RBX_RBX, "fixture source bytes are not exact MOV RBX, RBX")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OBSERVABLE_SIZE, "fixture output size changed")
    expect(original_output.stdout == mutated_output.stdout, "MOV→XCHG changed native RBX or EFLAGS state")
    before_rbx, before_flags, after_rbx, after_flags = struct.unpack("<QQQQ", mutated_output.stdout)
    expect((before_rbx, after_rbx) == (_RBX_VALUE, _RBX_VALUE), "RBX did not retain its exact input value")
    expect(
        (before_flags & _STATUS_FLAGS_MASK) == (flags & _STATUS_FLAGS_MASK),
        "fixture did not establish requested flags",
    )
    expect((before_flags & _STATUS_FLAGS_MASK) == (after_flags & _STATUS_FLAGS_MASK), "XCHG changed status flags")


def test_elf_x86_64_rbx_self_move_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "rbx-self-move-zero")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_rbx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero self-move changed the ELF image")


def test_elf_x86_64_rbx_self_move_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "rbx-self-move-partial")
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_rbx_xchg(monkeypatch)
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
    expect(partial_write_seen, "RBX self-move did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the ELF image")


def test_elf_x86_64_rbx_self_move_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native()
    binary_path = _build_fixture(tmp_path, "rbx-self-move-validation")
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_rbx_xchg(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), "RBX self-move did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "xchg rbx, rbx",
        f"validator observed an unrelated rewrite: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ELF image")
