"""Native evidence for the ELF x86-64 NOP equivalence group."""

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
_STATUS_FLAGS_MASK = 0xCD5
_ORIGINAL_BYTES = bytes((0x66, 0x90))
_MUTATED_BYTES = bytes((0x48, 0x90))
_OUTPUT_SIZE = 32


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _build_fixture(tmp_path: Path, flags: int) -> Path:
    compiler = _require_native()
    source = tmp_path / "nop-equivalence.S"
    binary_path = tmp_path / "nop-equivalence"
    source.write_text(
        f"""\
.text
.globl _start
.type _start,@function
_start:
    pushq ${flags:#x}
    popfq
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
    pushfq
    pop %r10
    mov %r10, observed(%rip)
    movabs $0x1122334455667788, %rax
    mov %rax, observed+16(%rip)
    .byte 0x66, 0x90
    pushfq
    pop %r10
    mov %r10, observed+8(%rip)
    mov %rax, observed+24(%rip)
    mov $42, %eax
    ret
.size compute, .-compute

.data
.balign 8
observed: .quad 0, 0
.section .note.GNU-stack,"",@progbits
""",
        encoding="ascii",
    )
    run_command(
        [compiler, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return binary_path


def _restrict_to_candidate(binary: Binary, monkeypatch: pytest.MonkeyPatch) -> int:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    instructions = binary.get_function_disasm(function_address)
    candidate = next(item for item in instructions if " ".join(str(item.get("disasm", "")).lower().split()) == "nop")
    address, size = int(candidate["addr"]), int(candidate["size"])
    expect(size == len(_ORIGINAL_BYTES), f"unexpected multi-byte NOP encoding: {candidate!r}")
    expect(binary.read_bytes(address, size) == _ORIGINAL_BYTES, "fixture did not encode the NOP as 66 90")
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    monkeypatch.setattr(
        binary,
        "get_function_disasm",
        lambda requested: [candidate] if requested == function_address else [],
    )
    return address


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


def _select_nop(monkeypatch: pytest.MonkeyPatch) -> None:
    def choose(equivalents: list[str]) -> str:
        expect("xchg rax, rax" in equivalents, f"NOP equivalence group was not selected: {equivalents!r}")
        expect("xchg eax, eax" not in equivalents, f"32-bit XCHG would clear upper RAX: {equivalents!r}")
        return "xchg rax, rax"

    monkeypatch.setattr("r2morph.mutations.instruction_substitution.random.choice", choose)


@pytest.mark.parametrize("flags", _INITIAL_FLAGS, ids=("carry-clear", "carry-set", "zero", "mixed"))
def test_elf_x86_64_nop_equivalence_66_90_to_xchg_eax_preserves_native_state_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flags: int
) -> None:
    binary_path = _build_fixture(tmp_path, flags)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _select_nop(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address = _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"bounded NOP equivalence was not applied: {result!r}")
        records = mutation_pass.get_records()
        expect(len(records) == 1, f"expected one NOP equivalence record, got {records!r}")
        record = records[0]
        expect(
            record.metadata["equivalence_replacement_pattern"] == "xchg rax, rax"
            and bytes.fromhex(record.original_bytes) == _ORIGINAL_BYTES
            and bytes.fromhex(record.mutated_bytes) == _MUTATED_BYTES,
            f"rewrite escaped the exact NOP-group profile: {record.to_dict()!r}",
        )
        expect(binary.read_bytes(address, len(_MUTATED_BYTES)) == _MUTATED_BYTES, "XCHG bytes were not exact")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(len(original_output.stdout) == len(mutated_output.stdout) == _OUTPUT_SIZE, "fixture output size changed")
    expect(original_output.stdout == mutated_output.stdout, "NOP-group rewrite changed native output or EFLAGS")
    before_flags, after_flags = struct.unpack_from("<QQ", mutated_output.stdout)
    expect((before_flags & _STATUS_FLAGS_MASK) == (flags & _STATUS_FLAGS_MASK), "fixture flags were not established")
    expect((before_flags & _STATUS_FLAGS_MASK) == (after_flags & _STATUS_FLAGS_MASK), "XCHG changed status flags")


def test_elf_x86_64_nop_equivalence_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, _INITIAL_FLAGS[0])
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _select_nop(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero NOP equivalence changed the ELF image")


def test_elf_x86_64_nop_equivalence_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, _INITIAL_FLAGS[0])
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _select_nop(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != _ORIGINAL_BYTES:
                partial_write_seen = True
                expect(real_write(address, data), "could not inject partial NOP-equivalence write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, "NOP equivalence did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the ELF image")


def test_elf_x86_64_nop_equivalence_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, _INITIAL_FLAGS[0])
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _select_nop(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), "NOP equivalence did not reach validation")
    expect(
        validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "xchg rax, rax",
        f"validator observed an unrelated rewrite: {validation_calls!r}",
    )
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ELF image")
