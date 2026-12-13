"""Structural evidence for NOP insertion in 32-bit Mach-O objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.session import MorphSession
from tests.integration.macho_x86_emulator import emulate_macho_x86_function, independent_eflags_states
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_nop_insertion.o"
_FIXTURE_SHA256 = "b6452abdf552c924300dae24f439fc66eef95ac2b544a12a58cc74001028bc31"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_SAFE_SELF_OPERATIONS = {"89c0", "87c9", "8d12"}
_EXPECTED_SAFE_MUTATIONS = 3


def _build_macho_x86_fixture(tmp_path: Path, instructions: str) -> Path:
    compiler = shutil.which("clang")
    if compiler is None:
        pytest.skip("clang is required to build the Mach-O i386 instruction fixture")
    source = tmp_path / "macho_x86_nop.s"
    target = tmp_path / "macho_x86_nop.o"
    source.write_text(
        ".text\n" ".globl _test_nops\n" "_test_nops:\n" f"{instructions}" "  retl\n",
        encoding="ascii",
    )
    run_command(
        [compiler, "-target", "i386-apple-macos10.13", "-c", source, "-o", target],
        check=True,
        text=True,
    )
    return target


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


@pytest.mark.integration
def test_macho_x86_nop_insertion_mutates_object_code_without_changing_layout(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        text_before = original[text_start : text_start + text["size"]]
        architecture = _architecture(binary)
        # Mach-O object symbols are not exposed as functions by radare2's `aa`.
        # Declare the single fixture function explicitly for this object-only pass check.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261205, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        mutations = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text_start : text_start + text["size"]]
    code_before = original[text_start : text_start + text["size"]]
    code_after = text_after
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)

    expect(
        hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256
        and architecture == _ARCHITECTURE
        and result["mutations_applied"] == 1
        and len(mutations) == 1
        and mutations[0]["mutation_kind"] == "nop_insertion"
        and mutations[0]["original_bytes"] == "89c0"
        and mutations[0]["mutated_bytes"] == "9090"
        and text_address <= mutations[0]["start_address"] < text_address + text["size"]
        and text_after != text_before
        and len(mutated) == len(original)
        and mutated[:28] == original[:28]
        and reopened_architecture == _ARCHITECTURE
        and all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(code_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
        f"{result=}, {architecture=}, {reopened_architecture=}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_preserves_safe_forms_and_rejects_unsafe_registers(tmp_path: Path) -> None:
    target = _build_macho_x86_fixture(
        tmp_path,
        "  pushl %eax\n"
        "  popl %eax\n"
        "  movl %eax, %eax\n"
        "  xchgl %ecx, %ecx\n"
        "  leal (%edx), %edx\n"
        "  movl %ebx, %ebx\n"
        "  movw %ax, %ax\n",
    )
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        code_before = original[text["paddr"] : text["paddr"] + text["size"]]
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 8, "seed": 20261212, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    text_after = mutated[text["paddr"] : text["paddr"] + text["size"]]
    changed_offsets = {
        offset for offset, (before, after) in enumerate(zip(original, mutated, strict=True)) if before != after
    }
    expected_offsets = {
        text["paddr"] + (record["start_address"] - text["vaddr"]) + offset
        for record in records
        for offset in range(len(bytes.fromhex(record["original_bytes"])))
    }
    expect(
        result["mutations_applied"] == _EXPECTED_SAFE_MUTATIONS
        and {record["original_bytes"] for record in records} == _SAFE_SELF_OPERATIONS
        and all(record["mutated_bytes"] == "9090" for record in records)
        and changed_offsets == expected_offsets
        and len(mutated) == len(original)
        and text_after != original[text["paddr"] : text["paddr"] + text["size"]]
        and all(
            emulate_macho_x86_function(code_before, eax=eax, eflags=flags)
            == emulate_macho_x86_function(text_after, eax=eax, eflags=flags)
            for eax in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)
            for flags in independent_eflags_states()
        ),
        f"{result=}, {records=}, {changed_offsets=}, {expected_offsets=}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = NopInsertionPass(
            {"probability": 0.0, "max_nops_per_function": 8, "seed": 20261212, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records() and target.read_bytes() == original,
        f"probability=0 changed Mach-O i386 image: {result!r}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_skips_non_object_images_byte_for_byte(tmp_path: Path) -> None:
    target = tmp_path / "macho_x86_nop_executable"
    image = bytearray(_FIXTURE.read_bytes())
    # MH_EXECUTE is filetype 2 in the 32-bit little-endian Mach-O header.
    image[12:16] = (2).to_bytes(4, "little")
    target.write_bytes(image)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 8, "seed": 20261212, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        file_type == "Executable file"
        and result == {"mutations_applied": 0, "functions_mutated": 0, "total_functions": 0}
        and not mutation_pass.get_records()
        and target.read_bytes() == original,
        f"non-object Mach-O i386 image was not rejected byte-for-byte: {file_type=}, {result=}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_macho_x86_fixture(
        tmp_path,
        "  pushl %eax\n  popl %eax\n  movl %eax, %eax\n"
        "  pushl %ebx\n  popl %ebx\n  pushl %ecx\n  popl %ecx\n  pushl %edx\n  popl %edx\n",
    )
    original = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-nop-validation-rejection")
    target = session.start(original_path)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261212, "use_creative_nops": False}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == original
        and session.cleanup(),
        f"validation rejection did not restore the full Mach-O image: {result!r}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_validator_exception_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_macho_x86_fixture(
        tmp_path,
        "  pushl %eax\n  popl %eax\n  movl %eax, %eax\n"
        "  pushl %ebx\n  popl %ebx\n  pushl %ecx\n  popl %ecx\n  pushl %edx\n  popl %edx\n",
    )
    original = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-nop-validation-error")
    target = session.start(original_path)

    def raise_validation_error(*_args: Any) -> Any:
        raise RuntimeError("simulated validator failure")

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261212, "use_creative_nops": False}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=raise_validation_error,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == original
        and session.cleanup(),
        "validator exception did not restore the full Mach-O image",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_restores_partial_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _build_macho_x86_fixture(
        tmp_path,
        "  pushl %eax\n  popl %eax\n  movl %eax, %eax\n"
        "  pushl %ebx\n  popl %ebx\n  pushl %ecx\n  popl %ecx\n  pushl %edx\n  popl %edx\n",
    )
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        instruction = next(
            instruction
            for instruction in binary.get_function_disasm(text["vaddr"])
            if instruction.get("disasm", "").lower() == "mov eax, eax"
        )
        address = instruction["addr"]
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if write_address == address and not partial_failure:
                partial_failure = True
                expect(real_write_bytes(write_address, data[:1]))
                return False
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261212, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        partial_failure
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == original,
        f"partial Mach-O i386 NOP write was not restored: {result!r}",
    )


@pytest.mark.integration
def test_macho_x86_nop_insertion_restores_incomplete_successful_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_macho_x86_fixture(
        tmp_path,
        "  pushl %eax\n  popl %eax\n  movl %eax, %eax\n"
        "  pushl %ebx\n  popl %ebx\n  pushl %ecx\n  popl %ecx\n  pushl %edx\n  popl %edx\n",
    )
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        instruction = next(
            instruction
            for instruction in binary.get_function_disasm(text["vaddr"])
            if instruction.get("disasm", "").lower() == "mov eax, eax"
        )
        address = instruction["addr"]
        real_write_bytes = binary.write_bytes
        partial_write = False

        def partial_write_reported_as_success(write_address: int, data: bytes) -> bool:
            nonlocal partial_write
            if write_address == address and not partial_write:
                partial_write = True
                expect(real_write_bytes(write_address, data[:1]))
                return True
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_reported_as_success)
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 1, "seed": 20261212, "use_creative_nops": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        partial_write
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and target.read_bytes() == original,
        f"incomplete Mach-O i386 NOP write was accepted: {result!r}",
    )
