"""Native evidence for the exact ELF x86-64 MOV EAX,0 to XOR EAX,EAX profile."""

from __future__ import annotations

import importlib.util
import platform
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.utils.assertions import expect
from tests.utils.process import run_command

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)

from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.mutations.pattern_generators import generator_xor_reg_reg
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_MOV_BYTES = bytes.fromhex("b800000000")
_XOR_BYTES = bytes.fromhex("31c0")
_MUTATED_BYTES = _XOR_BYTES + b"\x90" * (len(_MOV_BYTES) - len(_XOR_BYTES))
_POOL = "set_reg_to_0"


def _build_fixture(tmp_path: Path, name: str, *, carry_live: bool = False) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires an x86-64 ELF compiler")
    source = tmp_path / f"{name}.S"
    target = tmp_path / name
    live_branch = (
        """
    jc 1f
    mov $2, %eax
    ret
1:
    mov $1, %eax
    ret
"""
        if carry_live
        else "    ret\n"
    )
    entry_flag = "    stc\n" if carry_live else ""
    source.write_text(
        f"""
.section .text
.global _start
.type _start,@function
_start:
{entry_flag}    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    mov $0, %eax
    nop
    .rept 10
    nop
    .endr
{live_branch}.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
        encoding="ascii",
    )
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(target)],
        check=True,
        capture_output=True,
    )
    return target


def _select_xor_generator(monkeypatch: pytest.MonkeyPatch, mutation_pass: PatternSubstitutionPass) -> None:
    choices = randomness.choices
    enumerate_substitutions = mutation_pass._integration.enumerate_substitutions

    def choose_xor(population: list[Any], **kwargs: Any) -> list[Any]:
        if generator_xor_reg_reg in population:
            return [generator_xor_reg_reg] * int(kwargs["k"])
        return choices(population, **kwargs)

    def select_set_reg_pool(instructions: list[Any], os_type: str = "linux") -> list[dict[str, Any]]:
        return [edit for edit in enumerate_substitutions(instructions, os_type) if edit["pool"] == _POOL]

    monkeypatch.setattr(randomness, "choices", choose_xor)
    monkeypatch.setattr(mutation_pass._integration, "enumerate_substitutions", select_set_reg_pool)


def _new_pass(probability: float) -> PatternSubstitutionPass:
    return PatternSubstitutionPass({"probability": probability, "seed": 0, "max_substitutions_per_function": 1})


def _candidate_address(binary: Binary) -> int:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("target"))
    function_address = function.get("addr")
    if not isinstance(function_address, int):
        raise AssertionError(f"target function has no integer address: {function!r}")
    candidate = next(
        item
        for item in binary.get_function_disasm(function_address)
        if str(item.get("disasm", "")).lower() == "mov eax, 0"
    )
    expect(
        candidate.get("size") == len(_MOV_BYTES)
        and candidate.get("bytes") == _MOV_BYTES.hex()
        and not candidate.get("reloc"),
        f"unexpected MOV EAX,0 candidate: {candidate!r}",
    )
    return int(candidate["addr"])


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_zero_to_xor_preserves_native_result_and_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "mov-zero-to-xor")
    original_result = run_command([str(target)], capture_output=True)
    expect(original_result.returncode == 0, f"source fixture returned unexpected status: {original_result!r}")
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        mutation_pass = _new_pass(1.0)
        _select_xor_generator(monkeypatch, mutation_pass)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutated = binary.read_bytes(address, len(_MOV_BYTES))
        binary.save()
    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(mutated == _MUTATED_BYTES, f"unexpected exact XOR plus NOP bytes: {mutated.hex()}")
    expect(records[0].original_bytes == _MOV_BYTES.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes == _MUTATED_BYTES.hex(), records[0].to_dict())
    expect(records[0].original_disasm == "mov eax, 0", records[0].to_dict())
    expect(records[0].mutated_disasm == "xor eax, eax", records[0].to_dict())
    expect(mutated_result.returncode == original_result.returncode == 0, (original_result, mutated_result))


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_zero_to_xor_rejects_live_carry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_fixture(tmp_path, "mov-zero-to-xor-live-carry", carry_live=True)
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)
    expect(original_result.returncode == 1, f"live-CF source fixture returned unexpected status: {original_result!r}")
    mutation_pass = _new_pass(1.0)
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _candidate_address(binary)
        result = mutation_pass.apply(binary)
        binary.save()
    after = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "live-CF MOV-to-XOR rejection changed the image")
    expect(after.returncode == original_result.returncode == 1, (original_result, after))


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_zero_to_xor_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "mov-zero-to-xor-noop")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(0.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero MOV-to-XOR changed the ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_zero_to_xor_partial_write_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "mov-zero-to-xor-partial")
    original = target.read_bytes()
    mutation_pass = _new_pass(1.0)
    _select_xor_generator(monkeypatch, mutation_pass)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        real_read, real_write = binary.read_bytes, binary.write_bytes
        state: dict[str, int] = {}

        def partial_write(write_address: int, data: bytes) -> bool:
            if not state and write_address == address and real_read(write_address, len(data)) != data:
                expect(data == _MUTATED_BYTES, f"partial write was not exact XOR profile bytes: {data.hex()}")
                state["attempted"] = 1
                expect(real_write(write_address, data[:1]), "could not inject partial MOV-to-XOR write")
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(state.get("attempted") == 1, "MOV-to-XOR did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial MOV-to-XOR rollback changed the full ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_mov_zero_to_xor_validator_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "mov-zero-to-xor-validation")
    original = target.read_bytes()
    mutation_pass = _new_pass(1.0)
    _select_xor_generator(monkeypatch, mutation_pass)

    class RejectValidation:
        def __init__(self) -> None:
            self.validations: list[dict[str, object]] = []

        def validate_mutation(self, _binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            self.validations.append(record)
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(len(validator.validations) == 1, validator.validations)
    expect(validator.validations[0]["original_bytes"] == _MOV_BYTES.hex(), validator.validations[0])
    expect(validator.validations[0]["mutated_bytes"] == _MUTATED_BYTES.hex(), validator.validations[0])
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the full MOV-to-XOR ELF image")
