"""Native parity contract for the bounded ELF x86-64 EAX←ECX MOV-to-LEA profile."""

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
_FLAG_CASES = (0x000, 0x001, 0x044, 0x8D5)
_VALUE_CASES = (0, 1, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFFFFFFFFFF)
_MOV32_INSTRUCTION_SIZE_BYTES = 2


def _assembly(value: int, flags: int) -> str:
    return rf"""
.section .text
.global _start
.type _start,@function
_start:
    movabs ${value:#x}, %rcx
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
    mov %ecx, %eax
    pushfq
    pop %r11
    mov %rax, observed(%rip)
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
    source.write_text(_assembly(value, flags))
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(binary)],
        check=True,
        capture_output=True,
    )
    return binary


def _mutate_until_profile_selected(source: Path, tmp_path: Path) -> tuple[Path, PatternSubstitutionPass]:
    for seed in range(32):
        target = tmp_path / f"{source.name}-mutated-{seed}"
        shutil.copyfile(source, target)
        shutil.copymode(source, target)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass.apply(binary)
            binary.save()
        if any(record.metadata.get("pattern_pool") == "mov32_eax_ecx_lea" for record in mutation_pass.get_records()):
            return target, mutation_pass
    pytest.fail("no deterministic seed selected the bounded EAX←ECX MOV-to-LEA profile")


def _mov_eax_ecx_address(binary: Binary) -> int:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("target"))
    candidate = next(
        item
        for item in binary.get_function_disasm(int(function["addr"]))
        if str(item.get("disasm", "")).lower() == "mov eax, ecx"
    )
    expect(
        candidate.get("size") == _MOV32_INSTRUCTION_SIZE_BYTES and not candidate.get("reloc"),
        f"unexpected MOV fixture candidate: {candidate!r}",
    )
    return int(candidate["addr"])


def _install_partial_write_hook(binary: Binary, candidate_address: int) -> dict[str, int]:
    state: dict[str, int] = {}
    real_read, real_write = binary.read_bytes, binary.write_bytes

    def partial_write(address: int, data: bytes) -> bool:
        if not state and address == candidate_address and real_read(address, len(data)) != data:
            before = real_read(address, len(data))
            expect(data == bytes.fromhex("8d01"), f"partial write was not the exact LEA replacement: {data.hex()}")
            first_difference = next(i for i, pair in enumerate(zip(before, data, strict=True)) if pair[0] != pair[1])
            expect(first_difference + 1 < len(data), "MOV→LEA write lacks a partial-write range")
            state["attempted"] = 1
            expect(real_write(address, data[: first_difference + 1]), "could not inject partial write")
            return False
        return real_write(address, data)

    binary.write_bytes = partial_write
    return state


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize("value", _VALUE_CASES)
@pytest.mark.parametrize("flags", _FLAG_CASES)
def test_elf_x86_64_mov_to_lea_preserves_boundary_values_and_status_flags(
    value: int, flags: int, tmp_path: Path
) -> None:
    original = _build_fixture(tmp_path, "mov-lea-source", value, flags)
    expected = run_command([str(original)], capture_output=True, check=True)
    mutated, mutation_pass = _mutate_until_profile_selected(original, tmp_path)
    actual = run_command([str(mutated)], capture_output=True, check=True)

    expect(expected.stdout == actual.stdout, f"MOV→LEA changed value/RFLAGS: {expected.stdout!r} != {actual.stdout!r}")
    record = next(
        record for record in mutation_pass.get_records() if record.metadata.get("pattern_pool") == "mov32_eax_ecx_lea"
    )
    expect(record.original_disasm == "mov eax, ecx", f"unexpected MOV profile source: {record.original_disasm!r}")
    expect(record.mutated_disasm == "lea eax, [rcx]", f"unexpected MOV profile replacement: {record.mutated_disasm!r}")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_to_lea_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "mov-lea-noop", 0xFFFFFFFFFFFFFFFF, 0x8D5)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied MOV→LEA: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained MOV→LEA records")
    expect(target.read_bytes() == original, "probability=0 changed the ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_to_lea_partial_write_rolls_back_full_image(tmp_path: Path) -> None:
    source = _build_fixture(tmp_path, "mov-lea-rollback-source", 0x8000000000000000, 0x044)
    original = source.read_bytes()

    for seed in range(32):
        target = tmp_path / f"mov-lea-partial-{seed}"
        shutil.copyfile(source, target)
        write_state: dict[str, int] = {}
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            write_state = _install_partial_write_hook(binary, _mov_eax_ecx_address(binary))
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            result = mutation_pass.apply(binary)
            binary.save()
        if write_state:
            expect(result["mutations_applied"] == 0, f"partial write reported a mutation: {result!r}")
            expect(not mutation_pass.get_records(), "partial-write rollback retained a MOV→LEA record")
            expect(target.read_bytes() == original, "partial-write rollback changed the ELF image")
            return

    pytest.fail("no deterministic seed reached MOV→LEA write failure injection")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_to_lea_validator_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    source = _build_fixture(tmp_path, "mov-lea-validation-source", 1, 0x001)
    original = source.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations: list[dict[str, object]] = []

        def validate_mutation(self, _binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            self.validations.append(record)
            return SimpleNamespace(passed=False)

    for seed in range(32):
        target = tmp_path / f"mov-lea-rejected-{seed}"
        shutil.copyfile(source, target)
        validator = RejectValidation()
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            mutation_pass.bind_runtime(validation_manager=validator)
            result = mutation_pass.apply(binary)
            binary.save()
        if validator.validations:
            expect(
                validator.validations[0]["metadata"]["pattern_pool"] == "mov32_eax_ecx_lea",
                f"validator rejected an unrelated rewrite: {validator.validations[0]!r}",
            )
            expect(result["mutations_applied"] == 0, f"rejected edit reported a mutation: {result!r}")
            expect(not mutation_pass.get_records(), "validation rejection retained a MOV→LEA record")
            expect(target.read_bytes() == original, "validation rejection changed the ELF image")
            return

    pytest.fail("no deterministic seed reached MOV→LEA validation rejection")
