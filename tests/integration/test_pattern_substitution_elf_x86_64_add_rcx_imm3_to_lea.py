"""Native evidence for the exact dead-flags ELF x86-64 ADD RCX,3 to LEA profile."""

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
from r2morph.mutations.pattern_generators import generator_add_to_lea
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass

_LINUX_X86_64 = sys.platform == "linux" and platform.machine().lower() in {"x86_64", "amd64"}
_ADD_BYTES = bytes.fromhex("4883c103")
_LEA_BYTES = bytes.fromhex("488d4903")
_INSTRUCTION_SIZE = 4
_POOL = "add_small"
_EXIT_VALUE = 42


def _new_pass(probability: float) -> PatternSubstitutionPass:
    return PatternSubstitutionPass({"probability": probability, "seed": 0, "max_substitutions_per_function": 1})


def _build_fixture(tmp_path: Path, name: str) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires an x86-64 ELF compiler")
    source = tmp_path / f"{name}.S"
    target = tmp_path / name
    source.write_text(
        r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    xchg %rax, %rdi
    mov $60, %eax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    mov $39, %rcx
    add $3, %rcx
    lea (%rcx), %rax
    .rept 3
    nop
    .endr
    ret
.size target, .-target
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


def _build_signed_fixture(tmp_path: Path, name: str, immediate: int, *, carry_live: bool = False) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires an x86-64 ELF compiler")
    observe_carry = "    setc %al\n    movzbl %al, %eax\n" if carry_live else "    lea (%rcx), %rax\n"
    carry_setup = "    stc\n" if carry_live else ""
    source = tmp_path / f"{name}.S"
    target = tmp_path / name
    source.write_text(
        ".section .text\n"
        ".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call target\n"
        "    xchg %rax, %rdi\n"
        "    mov $60, %eax\n"
        "    syscall\n"
        ".size _start, .-_start\n"
        ".global target\n"
        ".type target,@function\n"
        "target:\n"
        + carry_setup
        + "    mov $39, %rcx\n"
        + f"    add ${immediate}, %rcx\n"
        + observe_carry
        + "    .rept 3\n"
        + "    nop\n"
        + "    .endr\n"
        + "    ret\n"
        + ".size target, .-target\n"
        + '.section .note.GNU-stack,"",@progbits\n',
        encoding="ascii",
    )
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(target)],
        check=True,
        capture_output=True,
    )
    return target


def _select_add_to_lea(monkeypatch: pytest.MonkeyPatch) -> None:
    choices = randomness.choices

    def choose_lea(population: list[Any], **kwargs: Any) -> list[Any]:
        if generator_add_to_lea in population:
            return [generator_add_to_lea] * int(kwargs["k"])
        return choices(population, **kwargs)

    monkeypatch.setattr(randomness, "choices", choose_lea)


def _target_function(binary: Binary) -> dict[str, Any]:
    return next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("target"))


def _candidate_address(binary: Binary) -> int:
    function = _target_function(binary)
    function_address = function.get("addr")
    if not isinstance(function_address, int):
        raise AssertionError(f"ELF entry function has no integer address: {function!r}")
    candidate = next(
        item
        for item in binary.get_function_disasm(function_address)
        if str(item.get("disasm", "")).lower() == "add rcx, 3"
    )
    expect(
        candidate.get("size") == _INSTRUCTION_SIZE
        and candidate.get("bytes") == _ADD_BYTES.hex()
        and not candidate.get("reloc"),
        f"unexpected ADD RCX,3 candidate: {candidate!r}",
    )
    return int(candidate["addr"])


def _signed_candidate_address(binary: Binary, immediate: int) -> tuple[int, bytes, bytes]:
    function = _target_function(binary)
    function_address = function.get("addr")
    if not isinstance(function_address, int):
        raise AssertionError(f"ELF entry function has no integer address: {function!r}")
    suffix = immediate & 0xFF
    original_bytes = bytes.fromhex(f"48 83 c1 {suffix:02x}")
    replacement_bytes = bytes.fromhex(f"48 8d 49 {suffix:02x}")
    candidate = next(
        item
        for item in binary.get_function_disasm(function_address)
        if bytes.fromhex(str(item.get("bytes", ""))) == original_bytes
    )
    expect(candidate.get("size") == len(original_bytes) and not candidate.get("reloc"), candidate)
    return int(candidate["addr"]), original_bytes, replacement_bytes


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_imm3_to_lea_preserves_native_exit_and_exact_rule_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "add-rcx-imm3-to-lea")
    expected = run_command([str(target)], capture_output=True)
    expect(expected.returncode == _EXIT_VALUE, f"fixture returned unexpected result: {expected!r}")
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        mutation_pass = _new_pass(1.0)
        _select_add_to_lea(monkeypatch)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        updated = binary.read_bytes(address, _INSTRUCTION_SIZE)
        binary.save()
    actual = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(updated == _LEA_BYTES, f"unexpected LEA RCX,[RCX+3] bytes: {updated.hex()}")
    expect(records[0].metadata.get("pattern_pool") == _POOL, records[0].to_dict())
    expect(records[0].original_bytes == _ADD_BYTES.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes == _LEA_BYTES.hex(), records[0].to_dict())
    expect(records[0].original_disasm == "add rcx, 3", records[0].to_dict())
    expect(records[0].mutated_disasm == "lea rcx, [rcx + 3]", records[0].to_dict())
    expect(actual.returncode == expected.returncode == _EXIT_VALUE, f"ADD→LEA changed result: {expected!r} {actual!r}")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_imm3_to_lea_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path, "add-rcx-imm3-to-lea-noop")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(0.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero ADD→LEA changed the complete ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_imm3_to_lea_partial_write_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "add-rcx-imm3-to-lea-partial")
    original = target.read_bytes()
    _select_add_to_lea(monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address = _candidate_address(binary)
        real_read, real_write = binary.read_bytes, binary.write_bytes
        state: dict[str, int] = {}

        def partial_write(write_address: int, data: bytes) -> bool:
            if not state and write_address == address and real_read(write_address, len(data)) != data:
                expect(data == _LEA_BYTES, f"partial write was not exact LEA bytes: {data.hex()}")
                state["attempted"] = 1
                expect(real_write(write_address, data[:1]), "could not inject partial ADD→LEA write")
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(state.get("attempted") == 1, "ADD→LEA did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial ADD→LEA rollback changed the complete ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_imm3_to_lea_validator_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path, "add-rcx-imm3-to-lea-validation")
    original = target.read_bytes()
    _select_add_to_lea(monkeypatch)

    class RejectValidation:
        def __init__(self) -> None:
            self.validations: list[dict[str, object]] = []

        def validate_mutation(self, _binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            self.validations.append(record)
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(1.0)
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(len(validator.validations) == 1, validator.validations)
    metadata = validator.validations[0].get("metadata")
    expect(isinstance(metadata, dict) and metadata.get("pattern_pool") == _POOL, validator.validations[0])
    expect(validator.validations[0]["mutated_bytes"] == _LEA_BYTES.hex(), validator.validations[0])
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validator rejection changed the complete ELF image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
@pytest.mark.parametrize(("immediate", "expected_exit"), [(-1, 38), (-8, 31)])
def test_elf_x86_64_add_rcx_signed_small_immediate_to_lea_preserves_result_and_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, immediate: int, expected_exit: int
) -> None:
    target = _build_signed_fixture(tmp_path, f"add-rcx-{immediate}-to-lea", immediate)
    baseline = run_command([str(target)], capture_output=True)
    expect(baseline.returncode == expected_exit, f"unexpected baseline result: {baseline!r}")
    _select_add_to_lea(monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address, original_bytes, replacement_bytes = _signed_candidate_address(binary, immediate)
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        updated = binary.read_bytes(address, len(replacement_bytes))
        binary.save()
    mutated = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(updated == replacement_bytes, f"unexpected LEA encoding: {updated.hex()}")
    expect(records[0].original_bytes == original_bytes.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes == replacement_bytes.hex(), records[0].to_dict())
    expect(records[0].metadata.get("pattern_pool") == _POOL, records[0].to_dict())
    expect(mutated.returncode == baseline.returncode == expected_exit, f"signed ADD→LEA changed result: {mutated!r}")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_signed_small_immediate_with_live_carry_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_signed_fixture(tmp_path, "add-rcx-negative-live-carry", -1, carry_live=True)
    original = target.read_bytes()
    baseline = run_command([str(target)], capture_output=True)
    _select_add_to_lea(monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "live-CF ADD→LEA changed the complete ELF image")
    expect(run_command([str(target)], capture_output=True).returncode == baseline.returncode)


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_signed_small_immediate_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_signed_fixture(tmp_path, "add-rcx-negative-noop", -1)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(0.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "probability-zero signed ADD→LEA changed the complete image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_signed_small_immediate_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_signed_fixture(tmp_path, "add-rcx-negative-partial", -1)
    original = target.read_bytes()
    _select_add_to_lea(monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        address, _original_bytes, replacement_bytes = _signed_candidate_address(binary, -1)
        original_write = binary.write_bytes
        injected = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal injected
            if write_address == address and not injected:
                expect(data == replacement_bytes, f"unexpected signed LEA write: {data.hex()}")
                injected = True
                expect(original_write(write_address, data[:1]), "could not inject partial signed LEA write")
                return False
            return original_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = _new_pass(1.0)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(injected, "signed ADD→LEA did not reach partial-write handling")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial signed ADD→LEA write changed the full image")


@pytest.mark.integration
@pytest.mark.skipif(not _LINUX_X86_64, reason="native parity requires Linux x86-64")
def test_elf_x86_64_add_rcx_signed_small_immediate_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_signed_fixture(tmp_path, "add-rcx-negative-validation", -1)
    original = target.read_bytes()
    _select_add_to_lea(monkeypatch)

    class RejectValidation:
        def __init__(self) -> None:
            self.validations: list[dict[str, object]] = []

        def validate_mutation(self, _binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            self.validations.append(record)
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _new_pass(1.0)
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(len(validator.validations) == 1, validator.validations)
    expect(validator.validations[0].get("mutated_disasm") == "lea rcx, [rcx + -1]", validator.validations[0])
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "signed ADD→LEA validator rejection changed the full image")
