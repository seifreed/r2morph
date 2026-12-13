"""Native differential coverage for the ELF ARM32 target."""

from __future__ import annotations

import platform
import shutil
import stat
import struct
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_ARM32_NOP_INSTRUCTION_SIZE = 4
_ARM32_EXPECTED_SUCCESS_EXIT = 42
_ARM32_EXPECTED_FAILURE_EXIT = 99


def _build_arm32_elf(tmp_path: Path, complex_fixture: bool = False) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 differential fixture")
    source = tmp_path / "arm32_exit.S"
    basic_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #40\n"
        "    mov r2, r2\n"
        "    add r2, r2, #2\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size _start, .-_start\n"
    )
    complex_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #40\n"
        "    mov r3, r2\n"
        "    mov r4, r4\n"
        "    cmp r3, #0\n"
        "    beq zero\n"
        "    add r2, r2, #2\n"
        "    b done\n"
        "zero:\n"
        "    add r2, r2, #2\n"
        "done:\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size _start, .-_start\n"
    )
    source.write_text(complex_source if complex_fixture else basic_source, encoding="ascii")
    binary_path = tmp_path / "arm32_exit"
    run_command(
        [
            compiler,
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
        text=True,
    )
    return binary_path


def _build_arm32_nop_observables_elf(tmp_path: Path, *, has_candidate: bool = True) -> Path:
    """Build a small A32 image where a redundant MOV is guarded by live flags."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 NOP fixture")
    source = tmp_path / "arm32_nop_observables.S"
    candidate = "    mov r2, r2\n" if has_candidate else "    mov r2, r3\n"
    register_setup = "" if has_candidate else "    mov r3, #41\n"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov r4, #77\n"
        "    bl compute\n"
        "    cmp r0, #42\n"
        "    bne fail\n"
        "    cmp r4, #77\n"
        "    bne fail\n"
        "    mov r0, #42\n"
        "    b exit\n"
        "fail:\n"
        "    mov r0, #99\n"
        "exit:\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #40\n"
        f"{register_setup}"
        "    cmp r2, #40\n"
        f"{candidate}"
        "    beq flags_preserved\n"
        "    mov r0, #98\n"
        "    bx lr\n"
        "flags_preserved:\n"
        "    add r2, r2, #2\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size compute, .-compute\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm32_nop_observables"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def _elf32_file_offset(path: Path, virtual_address: int, size: int) -> int:
    """Translate a file-backed ELF32 virtual address through its PT_LOAD table."""
    image = path.read_bytes()
    if image[:4] != b"\x7fELF" or image[4] != 1:
        raise AssertionError("expected an ELF32 fixture")
    phoff = struct.unpack_from("<I", image, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 42)
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type, p_offset, p_vaddr = struct.unpack_from("<III", image, offset)
        p_filesz = struct.unpack_from("<I", image, offset + 16)[0]
        if p_type == 1 and p_vaddr <= virtual_address and virtual_address + size <= p_vaddr + p_filesz:
            return p_offset + virtual_address - p_vaddr
    raise AssertionError(f"virtual address 0x{virtual_address:x} is not in a file-backed PT_LOAD")


def _require_arm32_qemu_runner() -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires Linux x86-64 with qemu-arm")
    if shutil.which("qemu-arm") is None or shutil.which("arm-linux-gnueabihf-gcc") is None:
        pytest.skip("ELF ARM32 differential execution requires qemu-arm and arm-linux-gnueabihf-gcc")


def _build_arm32_expansion_elf(tmp_path: Path, complex_fixture: bool = False) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the expansion fixture")
    source = tmp_path / "arm32_expansion.S"
    basic_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #20\n"
        "    mov r3, r2\n"
        "    mov r4, r4\n"
        "    lsl r2, r2, #1\n"
        "    add r2, r2, #2\n"
        "    mov r4, r3\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size compute, .-compute\n"
    )
    complex_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #20\n"
        "    mov r3, r2\n"
        "    mov r4, r4\n"
        "    cmp r3, #0\n"
        "    beq zero\n"
        "    lsl r2, r2, #1\n"
        "    b done\n"
        "zero:\n"
        "    lsl r2, r2, #1\n"
        "done:\n"
        "    add r2, r2, #2\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size compute, .-compute\n"
    )
    source.write_text(complex_source if complex_fixture else basic_source, encoding="ascii")
    binary_path = tmp_path / "arm32_expansion"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def _build_arm32_string_elf(tmp_path: Path) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 string fixture")
    source = tmp_path / "arm32_string.S"
    source.write_text(
        ".section .rodata\n"
        '.asciz "arm32-unreferenced-string-evidence"\n'
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov r0, #42\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm32_string"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def _build_arm32_referenced_string_elf(tmp_path: Path) -> Path:
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 referenced-string fixture")
    source = tmp_path / "arm32_referenced_string.S"
    source.write_text(
        ".section .rodata\n"
        'referenced_string: .asciz "arm32-referenced-string-evidence"\n'
        ".data\n"
        ".align 2\n"
        ".global referenced_string_pointer\n"
        "referenced_string_pointer: .word referenced_string\n"
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    ldr r1, =referenced_string\n"
        "    mov r0, #42\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm32_referenced_string"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def test_elf_arm32_instruction_substitution_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_elf(tmp_path)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = InstructionSubstitutionPass(
            config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM32 instruction substitution changed emulated execution",
    )


def test_elf_arm32_string_obfuscation_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_string_elf(tmp_path)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    original_bytes = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StringObfuscationPass(config={"probability": 1.0, "encoding": "rot13", "seed": 1337}).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(b"arm32-unreferenced-string-evidence" in original_bytes)
    expect(b"arm32-unreferenced-string-evidence" not in binary_path.read_bytes())
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM32 string obfuscation changed emulated execution",
    )


def test_elf_arm32_string_obfuscation_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_arm32_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    monkeypatch.setattr("r2morph.mutations.string_obfuscation.random.random", lambda: 0.0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = StringObfuscationPass(config={"probability": 0.0, "encoding": "rot13", "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "zero probability emitted a StringObfuscation record")
    expect(binary_path.read_bytes() == original_image, "zero probability changed the complete ELF ARM32 image")


def test_elf_arm32_string_obfuscation_rejects_referenced_strings_without_writes(tmp_path: Path) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_arm32_referenced_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    expect(b"arm32-referenced-string-evidence" in original_image)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = StringObfuscationPass(config={"probability": 1.0, "encoding": "rot13", "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "a referenced string emitted a mutation record")
    expect(binary_path.read_bytes() == original_image, "StringObfuscation changed a referenced ELF ARM32 string")


def test_elf_arm32_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_arm32_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    partial_write_seen = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen
            original_bytes = binary.read_bytes(address, len(data))
            if data != original_bytes and not partial_write_seen:
                partial_write_seen = True
                expect(write_bytes(address, data[:1]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StringObfuscationPass(config={"probability": 1.0, "encoding": "rot13", "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "the fixture did not reach the string write")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial string write left the ELF ARM32 image modified")


def test_elf_arm32_nop_insertion_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_elf(tmp_path)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 1337}).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM32 NOP insertion changed emulated execution",
    )


def test_elf_arm32_nop_rewrite_preserves_flags_and_callee_saved_state_and_writes_exact_instruction(
    tmp_path: Path,
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_arm32_nop_observables_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated_image = binary_path.read_bytes()
    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1 and len(records) == 1, f"expected one bounded A32 NOP rewrite: {result!r}")
    record = records[0]
    expect(
        len(bytes.fromhex(record.original_bytes)) == _ARM32_NOP_INSTRUCTION_SIZE,
        f"expected one A32 instruction: {record!r}",
    )
    expect(
        len(bytes.fromhex(record.mutated_bytes)) == _ARM32_NOP_INSTRUCTION_SIZE
        and record.original_bytes != record.mutated_bytes,
        f"replacement did not preserve the A32 instruction width: {record!r}",
    )
    file_offset = _elf32_file_offset(binary_path, record.start_address, _ARM32_NOP_INSTRUCTION_SIZE)
    expected_image = bytearray(original_image)
    expected_image[file_offset : file_offset + _ARM32_NOP_INSTRUCTION_SIZE] = bytes.fromhex(record.mutated_bytes)
    expect(
        mutated_image == bytes(expected_image),
        f"A32 NOP rewrite changed bytes outside the recorded instruction or wrote an unexpected instruction: "
        f"{file_offset=}, {record=}",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_ARM32_EXPECTED_SUCCESS_EXIT, "", ""),
        "A32 NOP rewrite changed condition flags, return value, or callee-saved r4",
    )


def test_elf_arm32_nop_probability_zero_and_unsafe_mov_are_noops(tmp_path: Path) -> None:
    _require_arm32_qemu_runner()
    candidate_path = _build_arm32_nop_observables_elf(tmp_path / "probability-zero")
    candidate_before = candidate_path.read_bytes()
    candidate_original = run_command(["qemu-arm", candidate_path], timeout=30)
    probability_zero_pass = NopInsertionPass(config={"max_nops_per_function": 1, "probability": 0.0, "seed": 1337})
    with Binary(candidate_path, writable=True) as binary:
        binary.analyze()
        zero_result = probability_zero_pass.apply(binary)
        binary.save()
    expect(zero_result["mutations_applied"] == 0 and not probability_zero_pass.get_records())
    expect(candidate_path.read_bytes() == candidate_before, "probability=0 changed the ELF ARM32 image")
    expect(
        run_command(["qemu-arm", candidate_path], timeout=30).returncode
        == candidate_original.returncode
        == _ARM32_EXPECTED_SUCCESS_EXIT
    )

    unsafe_path = _build_arm32_nop_observables_elf(tmp_path / "unsafe", has_candidate=False)
    unsafe_before = unsafe_path.read_bytes()
    unsafe_original = run_command(["qemu-arm", unsafe_path], timeout=30)
    unsafe_pass = NopInsertionPass(config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337})
    with Binary(unsafe_path, writable=True) as binary:
        binary.analyze()
        unsafe_result = unsafe_pass.apply(binary)
        binary.save()
    expect(unsafe_result["mutations_applied"] == 0 and not unsafe_pass.get_records())
    expect(unsafe_path.read_bytes() == unsafe_before, "non-redundant A32 MOV was rewritten")
    expect(
        run_command(["qemu-arm", unsafe_path], timeout=30).returncode
        == unsafe_original.returncode
        == _ARM32_EXPECTED_FAILURE_EXIT
    )


def test_elf_arm32_nop_partial_write_is_restored_and_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm32_qemu_runner()
    binary_path = _build_arm32_nop_observables_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original_mode = stat.S_IMODE(binary_path.stat().st_mode)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    mutation_pass = NopInsertionPass(
        config={"max_nops_per_function": 1, "probability": 1.0, "seed": 1337, "use_creative_nops": False}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes
        first_write = True

        def partial_first_write(address: int, data: bytes) -> bool:
            nonlocal first_write
            if first_write:
                first_write = False
                write_bytes(address, data[:2])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_first_write)
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(not first_write, "the NOP candidate did not exercise the injected partial-write failure")
    expect(result["mutations_applied"] == 0 and not records, f"partial A32 NOP write was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial A32 NOP write was not fully restored")
    restored_mode = stat.S_IMODE(binary_path.stat().st_mode)
    expect(
        restored_mode == original_mode,
        f"partial A32 NOP rollback changed executable mode: {original_mode:o} -> {restored_mode:o}",
    )
    restored = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (_ARM32_EXPECTED_SUCCESS_EXIT, "", ""),
        "restoring a partial A32 NOP write did not preserve execution: "
        f"original_execution={(original.returncode, original.stdout, original.stderr)!r}, "
        f"restored_execution={(restored.returncode, restored.stdout, restored.stderr)!r}, "
        f"original_mode={original_mode:o}, restored_mode={restored_mode:o}",
    )


def test_elf_arm32_register_substitution_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_elf(tmp_path)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM32 register substitution changed emulated execution",
    )


def test_elf_arm32_complex_pass_sequence_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_elf(tmp_path, complex_fixture=True)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        results = (
            NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 20260919}).apply(binary),
            InstructionSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260919}
            ).apply(binary),
            RegisterSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260919}
            ).apply(binary),
        )

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(
        all(result["mutations_applied"] > 0 for result in results)
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "complex ELF ARM32 mutation sequence changed emulated execution: "
        f"original={original.returncode, original.stdout, original.stderr!r}; "
        f"mutated={mutated.returncode, mutated.stdout, mutated.stderr!r}; "
        f"results={results!r}",
    )


def test_elf_arm32_constant_unfolding_zero_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 differential fixture")
    source = tmp_path / "arm32_constant.S"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r2, #0\n"
        "    add r2, r2, #42\n"
        "    mov r0, r2\n"
        "    bx lr\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm32_constant"
    run_command(
        [compiler, "-marm", "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = ConstantUnfoldingPass(config={"probability": 1.0, "seed": 20260919}).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ARM32 constant unfolding changed emulated execution: {result=}",
    )


def test_elf_arm32_instruction_expansion_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    binary_path = _build_arm32_expansion_elf(tmp_path)
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = InstructionExpansionPass(
            config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
        ).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM32 instruction expansion changed emulated execution",
    )


def test_elf_arm32_dead_code_injection_preserves_emulated_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32 differential execution requires a Linux x86-64 runner with qemu-arm")
    if shutil.which("qemu-arm") is None:
        raise RuntimeError("qemu-arm is required for the ELF ARM32 differential fixture")

    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    if compiler is None:
        raise RuntimeError("arm-linux-gnueabihf-gcc is required for the ELF ARM32 dead-code fixture")
    source = tmp_path / "arm32_dead_code.S"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov r7, #1\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov r1, #41\n" + "    nop\n" * 12 + "    add r0, r1, #1\n"
        "    bx lr\n"
        ".size compute, .-compute\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm32_dead_code"
    run_command(
        [compiler, "-marm", "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    original = run_command(["qemu-arm", binary_path], text=True, timeout=30)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = DeadCodeInjectionPass(
            {
                "max_injections_per_function": 1,
                "probability": 1.0,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        ).apply(binary)

    mutated = run_command(["qemu-arm", binary_path], text=True, timeout=30)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ELF ARM32 dead-code injection changed emulated execution: {result=}, {original=}, {mutated=}",
    )
