"""Exact native evidence for ELF x86-64 ADD-self to SHL expansion."""

from __future__ import annotations

import platform
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ADD_BYTES = bytes.fromhex("01 c0")
_SHL_BYTES = bytes.fromhex("d1 e0")
_X86_32_GPRS = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "ebp": 5, "esi": 6, "edi": 7}
_INPUTS = (0, 1, 0x40000000, 0x80000000, 0xFFFFFFFF)
_EXPECTED = tuple((value * 2) & 0xFFFFFFFF for value in _INPUTS)


def _require_native_x86_64_linux() -> str:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("this exact expansion profile requires native Linux x86-64")
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native x86-64 compiler is required")
    return compiler


def _build_fixture(tmp_path: Path, *, register: str = "eax", carry_live: bool = False) -> Path:
    compiler = _require_native_x86_64_linux()
    register_code = _X86_32_GPRS[register]
    add_bytes = bytes((0x01, 0xC0 | (register_code << 3) | register_code))
    inputs = ", ".join(f"0x{value:08x}" for value in _INPUTS)
    consume_carry = "    setc %cl\n    movzbl %cl, %ecx\n    add %ecx, %eax\n" if carry_live else ""
    source = tmp_path / "elf_x86_64_add_shl_profile.S"
    source.write_text(
        ".section .text\n"
        ".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "    lea inputs(%rip), %r12\n"
        "    lea results(%rip), %r13\n"
        f"    mov ${len(_INPUTS)}, %r14d\n"
        ".Lcase_loop:\n"
        f"    mov (%r12), %{register}\n"
        "    call transform\n"
        f"    mov %{register}, (%r13)\n"
        "    add $4, %r12\n"
        "    add $4, %r13\n"
        "    dec %r14d\n"
        "    jne .Lcase_loop\n"
        "    mov $1, %eax\n"
        "    mov $1, %edi\n"
        "    lea results(%rip), %rsi\n"
        f"    mov ${len(_INPUTS) * 4}, %edx\n"
        "    syscall\n"
        "    xor %edi, %edi\n"
        "    mov $60, %eax\n"
        "    syscall\n"
        ".size _start, .-_start\n"
        ".global transform\n"
        ".type transform,@function\n"
        "transform:\n"
        f"    .byte {', '.join(str(byte) for byte in add_bytes)}\n"
        f"{consume_carry}"
        "    .rept 20\n"
        "    nop\n"
        "    .endr\n"
        "    ret\n"
        ".size transform, .-transform\n"
        ".section .rodata\n"
        ".p2align 3\n"
        "inputs:\n"
        f"    .long {inputs}\n"
        ".section .bss\n"
        ".p2align 3\n"
        "results:\n"
        f"    .zero {len(_INPUTS) * 4}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "elf_x86_64_add_shl_profile"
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
def test_elf_x86_64_add_eax_self_to_shl_when_flags_are_dead_preserves_results(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original = _run(binary_path)
    expect(original[0] == 0 and original[1] == struct.pack("<5I", *_EXPECTED), f"bad baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    expect(result.get("mutations_applied") == 1, f"ADD-self candidate was not expanded: {result!r}")
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected exactly one ADD-self expansion: {records!r}")
    expect(records[0].original_bytes.lower() == _ADD_BYTES.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes.lower() == _SHL_BYTES.hex(), records[0].to_dict())
    expect(records[0].original_disasm.lower() == "add eax, eax", records[0].to_dict())
    expect(records[0].mutated_disasm.lower() == "shl eax, 1", records[0].to_dict())
    expect(_run(binary_path) == original, "ADD-self to SHL changed native result parity")


@pytest.mark.integration
@pytest.mark.parametrize("register", ["ecx", "edx", "ebx", "ebp", "esi", "edi"])
def test_elf_x86_64_add_gpr_self_to_shl_preserves_native_results(register: str, tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path, register=register)
    original = _run(binary_path)
    expect(original[0] == 0 and original[1] == struct.pack("<5I", *_EXPECTED), f"bad baseline: {original!r}")

    mutation_pass, result = _mutate(binary_path)
    records = mutation_pass.get_records()
    register_code = _X86_32_GPRS[register]
    expected_add = bytes((0x01, 0xC0 | (register_code << 3) | register_code))
    expected_shl = bytes((0xD1, 0xE0 | register_code))
    expect(result.get("mutations_applied") == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0].original_bytes.lower() == expected_add.hex(), records[0].to_dict())
    expect(records[0].mutated_bytes.lower() == expected_shl.hex(), records[0].to_dict())
    expect(records[0].original_disasm.lower() == f"add {register}, {register}", records[0].to_dict())
    expect(records[0].mutated_disasm.lower() == f"shl {register}, 1", records[0].to_dict())
    expect(_run(binary_path) == original, f"ADD-self to SHL changed native result for {register}")


@pytest.mark.integration
def test_elf_x86_64_add_eax_self_is_unchanged_when_carry_is_live(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path, carry_live=True)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass, result = _mutate(binary_path)
    expect(result.get("mutations_applied") == 0, f"live-CF ADD-self was expanded: {result!r}")
    expect(not mutation_pass.get_records(), "live-CF rejection retained mutation records")
    expect(binary_path.read_bytes() == original_image, "live-CF rejection changed the complete ELF image")
    expect(_run(binary_path) == original, "live-CF rejection changed native behavior")


@pytest.mark.integration
def test_elf_x86_64_add_eax_self_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 1337}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0, f"probability=0 expanded ADD-self: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ADD-self records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the full ELF image")
    expect(_run(binary_path) == original, "probability=0 changed native behavior")


@pytest.mark.integration
def test_elf_x86_64_add_eax_self_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1337}
    )
    target_addresses: set[int] = set()
    injected = False

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target_addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if bytes.fromhex(str(instruction.get("bytes", ""))) == _ADD_BYTES
        }
        expect(target_addresses, "fixture disassembly did not expose ADD EAX,EAX")
        original_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal injected
            if address in target_addresses and not injected:
                expect(data == _SHL_BYTES, f"unexpected replacement bytes: {data.hex()}")
                injected = True
                expect(original_write(address, data[:1]), "could not inject a partial SHL write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "ADD-self expansion did not reach partial-write handling")
    expect(result.get("mutations_applied") == 0, f"partial write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write did not restore the full ELF image")
    expect(_run(binary_path) == original, "partial-write rollback changed native behavior")


@pytest.mark.integration
def test_elf_x86_64_add_eax_self_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original = _run(original_path)
    session = MorphSession(tmp_path / "elf-x86-64-add-shl-validation-rollback")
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

    expect(result.get("mutations_applied") == 0, f"validator-rejected rewrite was counted: {result!r}")
    expect(len(validation_calls) == 1, f"rewrite did not reach validator exactly once: {validation_calls!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained mutation records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the full ELF image")
    expect(_run(working_path) == original, "validator rollback changed native behavior")
    expect(session.cleanup(), "validation session cleanup failed")
