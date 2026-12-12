"""Native differential coverage for StackStrings on Linux ELF x86-64."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import StackStringsPass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "stack_strings_elf_x86_64.s"
_STRING = b"stack-string-elf-x86-64"
_TAIL_STRING = b"stack-string-elf-x86-64-tail"
_NATIVE_ELF_X86_64 = platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}


def _build_fixture(tmp_path: Path, *, unsupported_reference: bool = False, tail_jump: bool = False) -> Path:
    compiler = shutil.which("clang") or shutil.which("gcc")
    if compiler is None:
        pytest.skip("ELF x86-64 StackStrings fixture requires clang or gcc")

    source = tmp_path / "stack_strings_elf_x86_64.s"
    source_text = _FIXTURE.read_text(encoding="ascii")
    if tail_jump:
        source_text = source_text.replace(
            "main:\n"
            "    sub $8, %rsp\n"
            "    lea stack_string_message(%rip), %rdi\n"
            "    call puts@PLT\n"
            "    xor %eax, %eax\n"
            "    add $8, %rsp\n"
            "    ret\n",
            "main:\n    lea stack_string_tail_message(%rip), %rdi\n    jmp stack_string_tail_target\n",
            1,
        )
    if unsupported_reference:
        source_text = source_text.replace(
            "    lea stack_string_message(%rip), %rdi\n",
            "    lea stack_string_message(%rip), %rdi\n    nop\n",
            1,
        )
    source.write_text(source_text, encoding="ascii")
    binary = tmp_path / "stack_strings_elf_x86_64"
    run_command(
        [compiler, "-no-pie", "-Wl,--build-id=none", source, "-o", binary],
        check=True,
        text=True,
    )
    return binary


def _run(binary: Path) -> tuple[int, bytes, bytes]:
    result = run_command([binary], timeout=10)
    return result.returncode, result.stdout, result.stderr


@pytest.mark.integration
@pytest.mark.skipif(not _NATIVE_ELF_X86_64, reason="native ELF x86-64 execution requires Linux x86-64")
def test_elf_x86_64_stack_strings_mutates_and_preserves_native_observables(tmp_path: Path) -> None:
    original = _build_fixture(tmp_path)
    protected = tmp_path / "stack_strings_elf_x86_64_mutated"
    shutil.copy2(original, protected)
    before_bytes = protected.read_bytes()
    baseline = _run(original)
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261212, "encoding": "xor_single", "interleave_junk": False}
    )

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    records = [record.to_dict() for record in mutation_pass.get_records()]
    checks = {
        "exactly one real mutation": result["strings_transformed"] == result["mutations_applied"] == 1
        and len(records) == 1
        and records[0].get("mutation_kind") == "stack_strings",
        "original literal is hidden": _STRING + b"\x00" not in after_bytes,
        "binary bytes changed": after_bytes != before_bytes,
        "native exit/stdout/stderr are preserved": _run(protected) == baseline and baseline[0] == 0,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
@pytest.mark.skipif(not _NATIVE_ELF_X86_64, reason="native ELF x86-64 execution requires Linux x86-64")
def test_elf_x86_64_stack_strings_preserves_tail_jump_stack_alignment(tmp_path: Path) -> None:
    original = _build_fixture(tmp_path, tail_jump=True)
    protected = tmp_path / "stack_strings_elf_x86_64_tail_mutated"
    shutil.copy2(original, protected)
    before_bytes = protected.read_bytes()
    baseline = _run(original)
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261212, "encoding": "xor_single", "interleave_junk": False}
    )

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    checks = {
        "tail transfer was rewritten": result["strings_transformed"] == 1 and len(mutation_pass.get_records()) == 1,
        "original literal is hidden": _TAIL_STRING + b"\x00" not in after_bytes,
        "binary bytes changed": after_bytes != before_bytes,
        "native exit/stdout/stderr are preserved": _run(protected) == baseline and baseline[0] == 0,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "baseline": baseline})


@pytest.mark.integration
@pytest.mark.skipif(not _NATIVE_ELF_X86_64, reason="native ELF x86-64 execution requires Linux x86-64")
def test_elf_x86_64_stack_strings_validation_rejection_restores_binary(tmp_path: Path) -> None:
    original = _build_fixture(tmp_path)
    protected = tmp_path / "stack_strings_elf_x86_64_rejected"
    shutil.copy2(original, protected)
    before_bytes = protected.read_bytes()
    baseline = _run(original)
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261212, "encoding": "xor_single", "interleave_junk": False}
    )
    validated_records: list[dict] = []

    def reject_mutation(binary, record):
        address = record["metadata"]["string_address"]
        size = record["metadata"]["string_size"]
        expect(binary.read_bytes(address, size) != _STRING + b"\x00")
        validated_records.append(record)
        return SimpleNamespace(passed=False)

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_mutation)
        result = mutation_pass.apply(binary)
        expect(len(validated_records) == 1, "native stack-string rewrite must reach rejecting validation")
        expect(result["strings_transformed"] == 0)
        expect(mutation_pass.get_records() == [])
        binary.save()

    after_bytes = protected.read_bytes()
    checks = {
        "literal and executable image were restored byte-for-byte": after_bytes == before_bytes,
        "native behavior remains unchanged": _run(protected) == baseline and baseline[0] == 0,
        "original literal is restored": _STRING + b"\x00" in after_bytes,
    }
    expect(all(checks.values()), {"checks": checks, "result": result})


@pytest.mark.integration
@pytest.mark.skipif(not _NATIVE_ELF_X86_64, reason="native ELF x86-64 execution requires Linux x86-64")
def test_elf_x86_64_stack_strings_rejects_nonadjacent_reference_without_writes(tmp_path: Path) -> None:
    unsupported = _build_fixture(tmp_path, unsupported_reference=True)
    before_bytes = unsupported.read_bytes()
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261212, "encoding": "xor_single", "interleave_junk": False}
    )

    with Binary(unsupported, writable=True) as binary:
        binary.analyze("aaa")
        with patch.object(binary, "write_bytes", wraps=binary.write_bytes) as write_bytes:
            result = mutation_pass.apply(binary)

    checks = {
        "all discovered strings were skipped without a supported callsite": (
            result["strings_found"] >= 1
            and result["strings_transformed"] == 0
            and result["strings_skipped"] == result["strings_found"]
        ),
        "no mutation record was emitted": mutation_pass.get_records() == [],
        "no file write was attempted": write_bytes.call_count == 0,
        "input bytes remain unchanged": unsupported.read_bytes() == before_bytes,
    }
    expect(all(checks.values()), {"checks": checks, "result": result})
