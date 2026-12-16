"""Exact native evidence for ELF x86-64 MOV-zero to XOR expansion."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_MOV_BYTES = bytes.fromhex("b8 00 00 00 00")
_XOR_NOP_BYTES = bytes.fromhex("31 c0 90 90 90")
_GPR_CODES = {
    "eax": 0,
    "ecx": 1,
    "edx": 2,
    "ebx": 3,
    "ebp": 5,
    "esi": 6,
    "edi": 7,
    "r8d": 8,
    "r9d": 9,
    "r10d": 10,
    "r11d": 11,
    "r12d": 12,
    "r13d": 13,
    "r14d": 14,
    "r15d": 15,
}
_MOV_ZERO_REGISTERS = tuple(register for register in _GPR_CODES if register != "eax")


def _require_native_x86_64_linux() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("this exact expansion profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _instruction_bytes(register: str) -> tuple[bytes, bytes]:
    code = _GPR_CODES[register]
    low = code & 7
    extended = code >> 3
    move = bytes((0x41, 0xB8 + low, 0, 0, 0, 0)) if extended else bytes((0xB8 + low, 0, 0, 0, 0))
    xor = bytes((0x45, 0x31, 0xC0 | (low << 3) | low)) if extended else bytes((0x31, 0xC0 | (low << 3) | low))
    return move, xor + b"\x90" * (len(move) - len(xor))


def _build_fixture(tmp_path: Path, *, carry_live: bool = False, register: str = "eax") -> Path:
    compiler = _require_native_x86_64_linux()
    observe_carry = "    setc %al\n    movzbl %al, %eax\n" if carry_live else "    add $1, %eax\n"
    move_bytes, _ = _instruction_bytes(register)
    move_assembly = f"    .byte {', '.join(str(byte) for byte in move_bytes)}\n"
    return_result = "" if register == "eax" else f"    mov %{register}, %eax\n"
    source = tmp_path / f"elf_x86_64_mov_zero_xor_{register}_profile.S"
    source.write_text(
        ".section .text\n"
        ".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    call transform\n"
        "    cmp $1, %eax\n"
        "    setne %dil\n"
        "    movzbl %dil, %edi\n"
        "    mov $60, %eax\n"
        "    syscall\n"
        ".size _start, .-_start\n"
        ".global transform\n"
        ".type transform,@function\n"
        "transform:\n"
        + ("    stc\n" if carry_live else "")
        + move_assembly
        + return_result
        + observe_carry
        + "    .rept 20\n"
        + "    nop\n"
        + "    .endr\n"
        + "    ret\n"
        + ".size transform, .-transform\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "elf_x86_64_mov_zero_xor_profile"
    run_command(
        [
            compiler,
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _run(binary_path: Path) -> tuple[int, bytes, bytes]:
    result = run_command([binary_path], timeout=30)
    return result.returncode, result.stdout, result.stderr


def _mutate(binary_path: Path) -> tuple[InstructionExpansionPass, dict[str, object]]:
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    return mutation_pass, result


@pytest.mark.integration
def test_elf_x86_64_mov_eax_zero_to_xor_when_flags_are_dead_preserves_result(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original = _run(binary_path)
    expect(original == (0, b"", b""), f"bad baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    records = mutation_pass.get_records()
    expect(result.get("mutations_applied") == 1 and len(records) == 1, result)
    expect(records[0].original_bytes.lower() == _MOV_BYTES.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes.lower() == _XOR_NOP_BYTES.hex(), records[0].to_dict())
    expect(records[0].original_disasm.lower() == "mov eax, 0", records[0].to_dict())
    expect(records[0].mutated_disasm.lower() == "xor eax, eax", records[0].to_dict())
    expect(_run(binary_path) == original, "MOV-zero to XOR changed native result parity")


@pytest.mark.integration
@pytest.mark.parametrize("register", _MOV_ZERO_REGISTERS, ids=_MOV_ZERO_REGISTERS)
def test_elf_x86_64_mov_gpr_zero_to_xor_preserves_result(tmp_path: Path, register: str) -> None:
    binary_path = _build_fixture(tmp_path, register=register)
    original = _run(binary_path)
    expect(original == (0, b"", b""), f"bad {register} baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    records = mutation_pass.get_records()
    move_bytes, xor_nop_bytes = _instruction_bytes(register)
    expect(result.get("mutations_applied") == 1 and len(records) == 1, result)
    expect(records[0].original_bytes.lower() == move_bytes.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes.lower() == xor_nop_bytes.hex(), records[0].to_dict())
    expect(records[0].original_disasm.lower() == f"mov {register}, 0", records[0].to_dict())
    expect(records[0].mutated_disasm.lower() == f"xor {register}, {register}", records[0].to_dict())
    expect(_run(binary_path) == original, f"MOV-zero to XOR changed {register} native result parity")


@pytest.mark.integration
def test_elf_x86_64_mov_eax_zero_is_unchanged_when_carry_is_live(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path, carry_live=True)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass, result = _mutate(binary_path)
    expect(result.get("mutations_applied") == 0, result)
    expect(not mutation_pass.get_records(), "live-CF rejection retained mutation records")
    expect(binary_path.read_bytes() == original_image, "live-CF rejection changed the full image")
    expect(_run(binary_path) == original == (0, b"", b""), "live-CF rejection changed native behavior")


@pytest.mark.integration
def test_elf_x86_64_mov_eax_zero_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 1337}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF image")
    expect(_run(binary_path) == (0, b"", b""))


@pytest.mark.integration
def test_elf_x86_64_mov_eax_zero_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337}
    )
    injected = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if bytes.fromhex(str(instruction.get("bytes", ""))) == _MOV_BYTES
        }
        expect(addresses, "fixture disassembly did not expose MOV EAX,0")
        write_bytes = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal injected
            if address in addresses and not injected:
                expect(data == _XOR_NOP_BYTES[:2], f"unexpected replacement bytes: {data.hex()}")
                injected = True
                expect(write_bytes(address, data[:1]), "could not inject a partial XOR write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(injected, "MOV-zero expansion did not reach partial-write handling")
    expect(result.get("mutations_applied") == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial write did not restore the full image")
    expect(_run(binary_path) == original, "partial-write rollback changed native behavior")


@pytest.mark.integration
def test_elf_x86_64_mov_eax_zero_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original = _run(original_path)
    session = MorphSession(tmp_path / "elf-x86-64-mov-zero-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0 and not mutation_pass.get_records(), result)
    expect(len(validation_calls) == 1, f"expansion did not reach validation once: {validation_calls!r}")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the full image")
    expect(_run(working_path) == original, "validator rollback changed native behavior")
    expect(session.cleanup(), "validation session cleanup failed")
