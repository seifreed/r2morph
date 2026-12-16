"""Native evidence for bounded ELF x86-64 increment/decrement substitutions."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_LINUX_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}
_VALUES = (
    pytest.param(0, id="zero"),
    pytest.param(1, id="one"),
    pytest.param(0x7FFFFFFFFFFFFFFF, id="signed-max"),
    pytest.param(0xFFFFFFFFFFFFFFFF, id="uint64-max"),
)
_DECREMENT_VALUES = (
    pytest.param(0, id="zero"),
    pytest.param(1, id="one"),
    pytest.param(0x8000000000000000, id="signed-min"),
    pytest.param(0xFFFFFFFFFFFFFFFF, id="uint64-max"),
)
_OUTPUT_SIZE = 8
_ORIGINAL = bytes.fromhex("48 83 c3 01")
_REPLACEMENT_AND_PADDING = bytes.fromhex("48 ff c3 90")
_REGISTER_CODES = {
    "rax": 0,
    "rcx": 1,
    "rdx": 2,
    "rbx": 3,
    "rbp": 5,
    "rsi": 6,
    "rdi": 7,
    **{f"r{index}": index for index in range(8, 16)},
}
_REGISTERS = tuple(_REGISTER_CODES)
_ADD_REGISTERS_EXCEPT_RBX = tuple(register for register in _REGISTERS if register != "rbx")


def _sub_dec_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    rex = 0x49 if code & 0x08 else 0x48
    low_code = code & 7
    return bytes((rex, 0x83, 0xE8 + low_code, 0x01)), bytes((rex, 0xFF, 0xC8 + low_code, 0x90))


def _add_inc_bytes(register: str) -> tuple[bytes, bytes]:
    code = _REGISTER_CODES[register]
    rex = 0x49 if code & 0x08 else 0x48
    low_code = code & 7
    return bytes((rex, 0x83, 0xC0 + low_code, 0x01)), bytes((rex, 0xFF, 0xC0 + low_code, 0x90))


def _require_native() -> str:
    if not _LINUX_X86_64:
        pytest.skip("this exact instruction-substitution profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _assembly(value: int, register: str = "rbx", *, carry_live: bool = False, operation: str = "add") -> str:
    opcode = (0xC0 if operation == "add" else 0xE8) + (_REGISTER_CODES[register] & 7)
    rex = 0x49 if _REGISTER_CODES[register] & 0x08 else 0x48
    observe = (
        "    setc %al\n    movzbl %al, %eax\n    mov %rax, observed(%rip)\n"
        if carry_live
        else f"    mov %{register}, observed(%rip)\n"
    )
    return f"""\
.text
.globl _start
.type _start,@function
_start:
    movabs ${value:#x}, %{register}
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
    .byte 0x{rex:02x}, 0x83, 0x{opcode:02x}, 0x01
{observe}    .rept 4
    nop
    .endr
    ret
.size compute, .-compute

.data
.balign 8
observed: .quad 0
.section .note.GNU-stack,"",@progbits
"""


def _build_fixture(
    tmp_path: Path,
    name: str,
    value: int,
    register: str = "rbx",
    *,
    carry_live: bool = False,
) -> Path:
    return _build_assembly_fixture(tmp_path, name, _assembly(value, register, carry_live=carry_live))


def _build_sub_fixture(tmp_path: Path, name: str, value: int, register: str, *, carry_live: bool = False) -> Path:
    return _build_assembly_fixture(tmp_path, name, _assembly(value, register, carry_live=carry_live, operation="sub"))


def _build_assembly_fixture(tmp_path: Path, name: str, source_text: str) -> Path:
    compiler = _require_native()
    source = tmp_path / f"{name}.S"
    binary_path = tmp_path / name
    source.write_text(source_text, encoding="ascii")
    run_command(
        [compiler, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return binary_path


def _new_pass(probability: float = 1.0) -> InstructionSubstitutionPass:
    mutation_pass = InstructionSubstitutionPass(
        {
            "max_substitutions_per_function": 1,
            "probability": probability,
            "force_different": True,
            "seed": 20261216,
        }
    )
    return mutation_pass


def _restrict_to_candidate(
    binary: Binary, monkeypatch: pytest.MonkeyPatch, register: str = "rbx", operation: str = "add"
) -> tuple[int, bytes]:
    function = next(item for item in binary.get_functions() if str(item.get("name", "")).endswith("compute"))
    function_address = int(function.get("offset", function.get("addr", 0)))
    candidate = next(
        item
        for item in binary.get_function_disasm(function_address)
        if " ".join(str(item.get("disasm", "")).lower().split()) == f"{operation} {register}, 1"
    )
    address, size = int(candidate["addr"]), int(candidate["size"])
    original_bytes = binary.read_bytes(address, size)
    opcode = 0xC0 if operation == "add" else 0xE8
    rex = 0x49 if _REGISTER_CODES[register] & 0x08 else 0x48
    original = bytes((rex, 0x83, opcode + (_REGISTER_CODES[register] & 7), 0x01))
    expect(
        size == len(original) and original_bytes == original,
        f"unexpected {operation.upper()} source encoding: {candidate!r}",
    )
    monkeypatch.setattr(binary, "get_functions", lambda: [function])
    return address, original_bytes


def _force_inc(monkeypatch: pytest.MonkeyPatch, register: str = "rbx", mnemonic: str = "inc") -> None:
    replacement = f"{mnemonic} {register}"
    monkeypatch.setattr(
        "r2morph.mutations.instruction_substitution.random.choice",
        lambda equivalents: replacement if replacement in equivalents else equivalents[0],
    )


@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_add_rbx_one_to_inc_preserves_native_result_when_cf_is_dead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: int
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-rbx-one-{value:x}", value)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, _ = _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"CF-dead ADD-to-INC was not applied: {result!r}")
        records = mutation_pass.get_records()
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == "inc rbx"
            and bytes.fromhex(records[0].original_bytes) == _ORIGINAL
            and bytes.fromhex(records[0].mutated_bytes) == _REPLACEMENT_AND_PADDING,
            f"unexpected bounded ADD-to-INC record: {records!r}",
        )
        expect(binary.read_bytes(address, len(_ORIGINAL)) == _REPLACEMENT_AND_PADDING, "wrong INC/NOP bytes")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(original_output.stdout == mutated_output.stdout, f"ADD-to-INC changed result for {value:#x}")
    expect(len(mutated_output.stdout) == _OUTPUT_SIZE, "fixture result has an unexpected size")
    expect(int.from_bytes(mutated_output.stdout, "little") == (value + 1) & 0xFFFFFFFFFFFFFFFF, "wrong result")


def test_elf_x86_64_add_rbx_one_with_live_cf_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "add-rbx-one-live-cf", 0xFFFFFFFFFFFFFFFF, carry_live=True)
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _, original_bytes = _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "live-CF ADD-to-INC changed the ELF image")
    expect(original_bytes == _ORIGINAL, "live-CF fixture source encoding mismatch")
    expect(
        original_output.stdout == mutated_output.stdout and original_output.returncode == mutated_output.returncode,
        "live-CF no-op changed observables",
    )


@pytest.mark.parametrize("register", _ADD_REGISTERS_EXCEPT_RBX)
def test_elf_x86_64_add_one_to_inc_with_live_cf_is_full_image_noop_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-{register}-one-live-cf", 0xFFFFFFFFFFFFFFFF, register, carry_live=True)
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"live-CF {register} ADD-to-INC changed the ELF image")
    expect(original_output.stdout == mutated_output.stdout, f"live-CF {register} no-op changed observables")


def test_elf_x86_64_add_rbx_one_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "add-rbx-one-zero", 1)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_inc(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero ADD-to-INC changed the ELF image")


def test_elf_x86_64_add_rbx_one_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "add-rbx-one-partial", 1)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_inc(monkeypatch)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(real_write(address, data[:1]), "could not inject partial ADD-to-INC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, "ADD-to-INC did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the ELF image")


def test_elf_x86_64_add_rbx_one_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path, "add-rbx-one-validation", 1)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_inc(monkeypatch)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), "ADD-to-INC did not reach validation")
    expect(validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == "inc rbx", validation_calls)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the ELF image")


@pytest.mark.parametrize("register", _ADD_REGISTERS_EXCEPT_RBX)
@pytest.mark.parametrize("value", _VALUES)
def test_elf_x86_64_add_one_to_inc_preserves_native_result_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-{register}-one-{value:x}", value, register)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original = _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"CF-dead ADD-to-INC was not applied: {result!r}")
        _, replacement = _add_inc_bytes(register)
        records = mutation_pass.get_records()
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == f"inc {register}"
            and bytes.fromhex(records[0].original_bytes) == original
            and bytes.fromhex(records[0].mutated_bytes) == replacement,
            f"unexpected bounded ADD-to-INC record: {records!r}",
        )
        expect(binary.read_bytes(address, len(original)) == replacement, "wrong INC/NOP bytes")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(original_output.stdout == mutated_output.stdout, f"ADD-to-INC changed {register} result for {value:#x}")
    expect(int.from_bytes(mutated_output.stdout, "little") == (value + 1) & 0xFFFFFFFFFFFFFFFF, "wrong result")


@pytest.mark.parametrize("register", _ADD_REGISTERS_EXCEPT_RBX)
def test_elf_x86_64_add_one_to_inc_probability_zero_is_full_image_noop_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-{register}-one-zero", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"probability-zero {register} rewrite changed ELF image")


@pytest.mark.parametrize("register", _ADD_REGISTERS_EXCEPT_RBX)
def test_elf_x86_64_add_one_to_inc_partial_write_restores_full_image_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-{register}-one-partial", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register)
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(real_write(address, data[:1]), f"could not inject partial {register} ADD-to-INC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register} ADD-to-INC did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"partial-write rollback changed {register} ELF image")


@pytest.mark.parametrize("register", _ADD_REGISTERS_EXCEPT_RBX)
def test_elf_x86_64_add_one_to_inc_validation_rejection_restores_full_image_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_fixture(tmp_path, f"add-{register}-one-validation", 1, register)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_inc(monkeypatch, register)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), f"{register} ADD-to-INC did not reach validation")
    expect(validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"inc {register}", validation_calls)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed {register} ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
@pytest.mark.parametrize("value", _DECREMENT_VALUES)
def test_elf_x86_64_sub_one_to_dec_preserves_native_result_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str, value: int
) -> None:
    binary_path = _build_sub_fixture(tmp_path, f"sub-{register}-one-{value:x}", value, register)
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register, "dec")
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        address, original = _restrict_to_candidate(binary, monkeypatch, register, "sub")
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 1, f"CF-dead SUB-to-DEC was not applied: {result!r}")
        original_encoding, replacement = _sub_dec_bytes(register)
        records = mutation_pass.get_records()
        expect(
            len(records) == 1
            and records[0].metadata["equivalence_replacement_pattern"] == f"dec {register}"
            and bytes.fromhex(records[0].original_bytes) == original_encoding == original
            and bytes.fromhex(records[0].mutated_bytes) == replacement,
            f"unexpected bounded SUB-to-DEC record: {records!r}",
        )
        expect(binary.read_bytes(address, len(original)) == replacement, "wrong DEC/NOP bytes")
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(original_output.returncode == mutated_output.returncode == 0, "fixture did not exit successfully")
    expect(original_output.stdout == mutated_output.stdout, f"SUB-to-DEC changed {register} result for {value:#x}")
    expect(int.from_bytes(mutated_output.stdout, "little") == (value - 1) & 0xFFFFFFFFFFFFFFFF, "wrong result")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_sub_one_to_dec_with_live_cf_is_full_image_noop_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_sub_fixture(tmp_path, f"sub-{register}-one-live-cf", 0, register, carry_live=True)
    original_image = binary_path.read_bytes()
    original_output = run_command([binary_path], capture_output=True, timeout=30)
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register, "dec")
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register, "sub")
        result = mutation_pass.apply(binary)
        binary.save()
    mutated_output = run_command([binary_path], capture_output=True, timeout=30)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"live-CF {register} SUB-to-DEC changed the ELF image")
    expect(original_output.stdout == mutated_output.stdout, "live-CF no-op changed observables")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_sub_one_to_dec_probability_zero_is_full_image_noop_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_sub_fixture(tmp_path, f"sub-{register}-one-zero", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass(probability=0.0)
    _force_inc(monkeypatch, register, "dec")
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register, "sub")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"probability-zero {register} SUB-to-DEC changed image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_sub_one_to_dec_partial_write_restores_full_image_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_sub_fixture(tmp_path, f"sub-{register}-one-partial", 1, register)
    original_image = binary_path.read_bytes()
    mutation_pass = _new_pass()
    _force_inc(monkeypatch, register, "dec")
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register, "sub")
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            if not partial_write_seen and data != binary.read_bytes(address, len(data)):
                partial_write_seen = True
                expect(real_write(address, data[:1]), f"could not inject partial {register} SUB-to-DEC write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_seen, f"{register} SUB-to-DEC did not reach partial-write injection")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"partial-write rollback changed {register} ELF image")


@pytest.mark.parametrize("register", _REGISTERS)
def test_elf_x86_64_sub_one_to_dec_validation_rejection_restores_full_image_for_each_declared_register(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, register: str
) -> None:
    binary_path = _build_sub_fixture(tmp_path, f"sub-{register}-one-validation", 1, register)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = _new_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    _force_inc(monkeypatch, register, "dec")
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        _restrict_to_candidate(binary, monkeypatch, register, "sub")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(bool(validation_calls), f"{register} SUB-to-DEC did not reach validation")
    expect(validation_calls[0]["metadata"]["equivalence_replacement_pattern"] == f"dec {register}", validation_calls)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, f"validator rejection changed {register} ELF image")
