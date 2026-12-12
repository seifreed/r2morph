"""Native semantic evidence for ELF x86-64 StringObfuscation."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from tests.utils.assertions import expect
from tests.utils.process import run_command


@pytest.mark.integration
def test_elf_x86_64_string_obfuscation_preserves_native_exit_code_and_hides_unreferenced_string(
    tmp_path: Path,
) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86-64 string fixture")

    source = tmp_path / "elf_x86_64_string_obfuscation.S"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        "_start:\n"
        "    mov $60, %rax\n"
        "    mov $42, %rdi\n"
        "    syscall\n"
        ".section .rodata\n"
        ".type unreferenced_evidence_string,@object\n"
        "unreferenced_evidence_string:\n"
        '    .asciz "platform-string-evidence"\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "elf_x86_64_string_obfuscation"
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
    original = run_command([binary_path], text=True, timeout=30)
    marker = b"platform-string-evidence"
    expect(marker in binary_path.read_bytes(), "fixture is missing its unreferenced marker")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
        ).apply(binary)

    mutated_bytes = binary_path.read_bytes()
    mutated = run_command([binary_path], text=True, timeout=30)
    expect(result["mutations_applied"] == 1, f"unreferenced string was not obfuscated: {result!r}")
    expect(marker not in mutated_bytes, "unreferenced marker remained in the mutated binary")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF x86-64 string obfuscation changed native execution",
    )


@pytest.mark.integration
def test_elf_x86_64_string_obfuscation_validation_rejection_restores_binary(tmp_path: Path) -> None:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("clang or gcc is required for the ELF x86-64 string fixture")

    source = tmp_path / "elf_x86_64_string_obfuscation_rejected.S"
    source.write_text(
        ".text\n"
        ".globl _start\n"
        "_start:\n"
        "    mov $60, %rax\n"
        "    mov $42, %rdi\n"
        "    syscall\n"
        ".section .rodata\n"
        ".type unreferenced_evidence_string,@object\n"
        "unreferenced_evidence_string:\n"
        '    .asciz "platform-string-evidence"\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "elf_x86_64_string_obfuscation_rejected"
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
    before_bytes = binary_path.read_bytes()
    original = run_command([binary_path], text=True, timeout=30)
    marker = b"platform-string-evidence"
    validation_calls: list[dict] = []

    def reject_mutation(binary, record):
        address = record["start_address"]
        size = record["metadata"]["string_length"]
        expect(binary.read_bytes(address, size) != marker)
        validation_calls.append(record)
        return SimpleNamespace(passed=False)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1, "seed": 1337}
        )
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=reject_mutation,
        )
        result = mutation_pass.apply(binary)
        expect(len(validation_calls) == 1, "native string obfuscation must reach rejecting validation")
        expect(result["mutations_applied"] == 0)
        expect(mutation_pass.get_records() == [])
        binary.save()

    after_bytes = binary_path.read_bytes()
    after = run_command([binary_path], text=True, timeout=30)
    expect(after_bytes == before_bytes, "validation rejection must restore original ELF bytes")
    expect(marker in after_bytes, "validation rejection must restore the original literal")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (after.returncode, after.stdout, after.stderr)
        == (42, "", ""),
        "validation rollback changed native execution",
    )
