"""Native evidence for the exact ELF x86-64 MOV EBX,EDX to LEA EBX,[RDX] profile."""

from __future__ import annotations

import importlib.util
import platform
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.utils.assertions import expect
from tests.utils.process import run_command

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)

from r2morph.core.binary import Binary
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_FLAGS_CASES = (0x202, 0x203, 0x246, 0xA92)
_VALUE_CASES = (0, 1, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFFFFFFFF)
_MOV_BYTES = bytes.fromhex("89d3")
_LEA_BYTES = bytes.fromhex("8d1a")
_INSTRUCTION_SIZE = 2
_PROFILE = "mov32_ebx_edx_lea"


def _assembly(value: int, flags: int) -> str:
    return rf"""
.section .text
.global _start
.type _start,@function
_start:
    movabs ${value:#x}, %rdx
    pushq ${flags:#x}
    popfq
    call target
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $24, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    pushfq
    pop %r10
    mov %edx, %ebx
    pushfq
    pop %r11
    mov %rbx, observed(%rip)
    mov %r10, observed+8(%rip)
    mov %r11, observed+16(%rip)
    .rept 4
    nop
    .endr
    ret
.size target, .-target
.section .data
.balign 8
observed: .quad 0, 0, 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(tmp_path: Path, name: str, value: int, flags: int) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires an x86-64 ELF compiler")
    source = tmp_path / f"{name}.S"
    binary = tmp_path / name
    source.write_text(_assembly(value, flags), encoding="ascii")
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(binary)],
        check=True,
        capture_output=True,
    )
    return binary


def _new_profile_pass(probability: float, seed: int = 0) -> PatternSubstitutionPass:
    mutation_pass = PatternSubstitutionPass({"probability": probability, "seed": seed})
    mutation_pass._integration.enumerate_substitutions = lambda _instructions: []
    return mutation_pass


def _candidate_address(binary: Binary) -> int:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("target"))
    candidate = next(
        item
        for item in binary.get_function_disasm(int(function["addr"]))
        if str(item.get("disasm", "")).lower() == "mov ebx, edx"
    )
    expect(
        candidate.get("size") == _INSTRUCTION_SIZE
        and candidate.get("bytes") == _MOV_BYTES.hex()
        and not candidate.get("reloc"),
        f"unexpected exact MOV EBX,EDX candidate: {candidate!r}",
    )
    return int(candidate["addr"])


def _install_partial_write_hook(binary: Binary, address: int) -> dict[str, int]:
    state: dict[str, int] = {}
    real_read, real_write = binary.read_bytes, binary.write_bytes

    def partial_write(write_address: int, data: bytes) -> bool:
        if not state and write_address == address and real_read(write_address, len(data)) != data:
            expect(data == _LEA_BYTES, f"partial write was not the exact LEA replacement: {data.hex()}")
            expect(len(data) == _INSTRUCTION_SIZE, f"unexpected LEA width: {len(data)}")
            state["attempted"] = 1
            expect(real_write(write_address, data[:1]), "could not inject partial MOV-to-LEA write")
            return False
        return real_write(write_address, data)

    binary.write_bytes = partial_write
    return state


def test_elf_x86_64_mov_ebx_edx_profile_requires_exact_encoding_and_no_relocation() -> None:
    candidates = [
        {"disasm": "mov ebx, edx", "size": _INSTRUCTION_SIZE, "bytes": _MOV_BYTES.hex(), "reloc": False},
        {"disasm": "mov ebx, edx", "size": _INSTRUCTION_SIZE, "bytes": "89d1", "reloc": False},
        {"disasm": "mov ebx, edx", "size": _INSTRUCTION_SIZE + 1, "bytes": _MOV_BYTES.hex(), "reloc": False},
        {"disasm": "mov ebx, edx", "size": _INSTRUCTION_SIZE, "bytes": _MOV_BYTES.hex(), "reloc": True},
        {"disasm": "mov ebx, edx", "size": _INSTRUCTION_SIZE, "bytes": _MOV_BYTES.hex(), "reloc": None},
        {"disasm": "mov ecx, edx", "size": _INSTRUCTION_SIZE, "bytes": _MOV_BYTES.hex(), "reloc": False},
    ]

    edits = PatternSubstitutionPass._elf_x86_64_mov32_lea_edits(candidates)

    expect(len(edits) == 1, edits)
    expect(edits[0]["pool"] == _PROFILE and edits[0]["index"] == 0, edits[0])
    expect(edits[0]["replacement"][0].opcode == "lea ebx, [rdx]", edits[0])


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("value", _VALUE_CASES)
@pytest.mark.parametrize("flags", _FLAGS_CASES)
def test_elf_x86_64_mov_ebx_edx_to_lea_preserves_values_and_status_flags(
    value: int, flags: int, tmp_path: Path
) -> None:
    original = _build_fixture(tmp_path, "mov-ebx-edx-source", value, flags)
    expected = run_command([str(original)], capture_output=True, check=True)
    with Binary(original, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        mutation_pass = _new_profile_pass(1.0)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        updated = binary.read_bytes(address, _INSTRUCTION_SIZE)
        binary.save()
    actual = run_command([str(original)], capture_output=True, check=True)

    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(updated == _LEA_BYTES, f"unexpected exact replacement bytes: {updated.hex()}")
    expect(records[0].metadata.get("pattern_pool") == _PROFILE, records[0].to_dict())
    expect(records[0].original_bytes == _MOV_BYTES.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes == _LEA_BYTES.hex(), records[0].to_dict())
    expect(records[0].original_disasm == "mov ebx, edx", records[0].to_dict())
    expect(records[0].mutated_disasm == "lea ebx, [rdx]", records[0].to_dict())
    expect(
        expected.stdout == actual.stdout,
        f"MOV→LEA changed RBX value or RFLAGS: {expected.stdout!r} != {actual.stdout!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_ebx_edx_to_lea_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "mov-ebx-edx-noop", 0xFFFFFFFFFFFFFFFF, 0xA92)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_profile_pass(0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "zero-probability MOV-to-LEA changed the complete ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_ebx_edx_to_lea_partial_write_rolls_back_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "mov-ebx-edx-partial", 0x8000000000000000, 0x246)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_state = _install_partial_write_hook(binary, _candidate_address(binary))
        mutation_pass = _new_profile_pass(1.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state.get("attempted") == 1, "exact MOV-to-LEA rewrite did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial MOV-to-LEA rollback changed the complete ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_ebx_edx_to_lea_validator_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "mov-ebx-edx-validation", 1, 0x203)
    original = target.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations: list[dict[str, object]] = []

        def validate_mutation(self, _binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            self.validations.append(record)
            return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        validator = RejectValidation()
        mutation_pass = _new_profile_pass(1.0)
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        restored_candidate = binary.read_bytes(address, _INSTRUCTION_SIZE)
        binary.save()

    expect(len(validator.validations) == 1, validator.validations)
    expect(validator.validations[0]["metadata"]["pattern_pool"] == _PROFILE, validator.validations[0])
    expect(validator.validations[0]["mutated_bytes"] == _LEA_BYTES.hex(), validator.validations[0])
    expect(restored_candidate == _MOV_BYTES, f"validator rejection left unexpected bytes: {restored_candidate.hex()}")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the complete ELF image")
