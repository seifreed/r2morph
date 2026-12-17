"""Native PE x86-64 instruction-substitution regression cases."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_MIN_PARTIAL_WRITE_LENGTH = 2


def _toolchain() -> tuple[str, str | None]:
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if is_windows and compiler is None:
        raise RuntimeError("a MinGW x86-64 compiler is required for native Windows PE tests")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and native Windows or Wine runtime are required")
    return compiler, runtime


def _execute(path: Path, runtime: str | None):
    command = [str(path)] if runtime is None else [runtime, str(path)]
    return run_command(command, timeout=30)


def _file_offset(sections: list[dict[str, Any]], address: int) -> int:
    for section in sections:
        virtual_start = int(section.get("vaddr", 0))
        section_size = int(section.get("size", 0))
        if virtual_start <= address < virtual_start + section_size:
            return int(section["paddr"]) + address - virtual_start
    raise AssertionError(f"PE mutation address 0x{address:x} is outside all sections")


def _build_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _toolchain()
    source = tmp_path / "substitution_flags.c"
    source.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "__attribute__((noinline)) uint32_t add_carry(uint32_t value, uint32_t *carry) {\n"
        "  uint32_t result;\n"
        "  unsigned char flag;\n"
        '  __asm__ volatile("addl $1, %%eax\\n\\tsetb %%dl\\n\\tmovl %%eax, %%eax"\n'
        '                   : "=a"(result), "=d"(flag)\n'
        '                   : "0"(value)\n'
        '                   : "cc");\n'
        "  *carry = flag;\n"
        "  return result;\n"
        "}\n"
        "int main(void) {\n"
        "  static const uint32_t values[] = {0, 1, 41, 0x7fffffffU, 0xfffffffeU, 0xffffffffU};\n"
        "  for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {\n"
        "    uint32_t carry = 0;\n"
        "    uint32_t result = add_carry(values[i], &carry);\n"
        '    printf("%08x:%08x:%u\\n", values[i], result, carry);\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "substitution_flags.exe"
    run_command([compiler, "-O2", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


@pytest.mark.integration
def test_pe_x86_64_substitution_preserves_live_carry_and_optimized_outputs(tmp_path: Path) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    before = binary_path.read_bytes()
    original = _execute(binary_path, runtime)
    expect(original.returncode == 0, f"optimized PE fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target_function = next(
            function for function in binary.get_functions() if "add_carry" in function.get("name", "")
        )
        target_address = int(target_function.get("addr", target_function.get("offset", 0)))
        sections = binary.get_sections()
        target_instructions = binary.get_function_disasm(target_address)
        carry_add = next(
            instruction
            for instruction in target_instructions
            if instruction.get("disasm", "").lower().startswith("add eax, 1")
        )
        carry_add_address = int(carry_add["addr"])
        carry_add_bytes = binary.read_bytes(carry_add_address, int(carry_add["size"]))
        mutation_pass = InstructionSubstitutionPass(
            {
                "probability": 1.0,
                "max_substitutions_per_function": 20,
                "force_different": True,
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        expect(result["mutations_applied"] > 0, f"no PE substitutions were applied: {result!r}")
        expect(
            all(record.start_address != carry_add_address for record in records),
            "live-CF `add eax, 1` was recorded as substituted",
        )
        expect(
            binary.read_bytes(carry_add_address, len(carry_add_bytes)) == carry_add_bytes,
            "live-CF `add eax, 1` bytes changed (for example to CF-preserving-incompatible INC)",
        )
        recorded_offsets = {
            offset
            for record in records
            for offset in range(
                _file_offset(sections, record.start_address),
                _file_offset(sections, record.start_address) + len(bytes.fromhex(record.original_bytes)),
            )
        }

    after = binary_path.read_bytes()
    changed_offsets = {index for index, (old, new) in enumerate(zip(before, after, strict=True)) if old != new}
    expect(
        changed_offsets <= recorded_offsets,
        f"unrecorded PE writes occurred: {changed_offsets - recorded_offsets}",
    )
    for record in records:
        file_offset = _file_offset(sections, record.start_address)
        recorded_bytes = bytes.fromhex(record.mutated_bytes)
        expect(
            after[file_offset : file_offset + len(recorded_bytes)] == recorded_bytes,
            f"PE write at 0x{record.start_address:x} differs from its mutation record",
        )

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE integrity check failed")
    mutated = _execute(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        {
            "original": (original.returncode, original.stdout),
            "mutated": (mutated.returncode, mutated.stdout),
            "records": [record.to_dict() for record in records],
        },
    )


@pytest.mark.integration
def test_pe_x86_64_substitution_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, _runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionSubstitutionPass({"probability": 0.0, "force_different": True, "seed": 1337})
        result = mutation_pass.apply(binary)
        expect(result["mutations_applied"] == 0, f"probability=0 applied a mutation: {result!r}")
        expect(not mutation_pass.get_records(), "probability=0 retained mutation records")

    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE image")


@pytest.mark.integration
def test_pe_x86_64_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    original_path, runtime = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original_execution = _execute(original_path, runtime)
    expect(original_execution.returncode == 0, "original optimized PE fixture failed")

    session = MorphSession(tmp_path / "substitution-rollback-session")
    working_path = session.start(original_path)
    mutation_pass = InstructionSubstitutionPass(
        {"probability": 1.0, "force_different": True, "max_substitutions_per_function": 1, "seed": 1337}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)

    rejected_image = working_path.read_bytes()
    rejected_execution = _execute(working_path, runtime)
    expect(result["mutations_applied"] == 0, f"rejected mutations were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained mutation records")
    expect(rejected_image == original_image, "validation rejection failed to restore the complete PE image")
    expect(
        (rejected_execution.returncode, rejected_execution.stdout)
        == (original_execution.returncode, original_execution.stdout),
        "validation rejection changed native fixture output",
    )
    expect(session.cleanup(), "instruction-substitution session cleanup failed")


@pytest.mark.integration
def test_pe_x86_64_substitution_partial_write_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original_execution = _execute(binary_path, runtime)
    expect(original_execution.returncode == 0, f"original PE fixture failed: {original_execution!r}")
    write_state: dict[str, Any] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        original_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_state:
                if len(data) < _MIN_PARTIAL_WRITE_LENGTH:
                    return False
                original_bytes = binary.read_bytes(address, len(data))
                write_state.update(address=address, original_bytes=original_bytes)
                partial_size = max(1, len(data) // 2)
                expect(
                    original_write_bytes(address, data[:partial_size]),
                    "could not inject the partial PE instruction write",
                )
                return False
            if address == write_state["address"] and data == write_state["original_bytes"]:
                return original_write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = InstructionSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "force_different": True, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        expect(write_state, "the fixture did not exercise a partial instruction write")
        expect(result["mutations_applied"] == 0, f"rejected partial write was counted: {result!r}")
        expect(not mutation_pass.get_records(), "partial-write rollback retained a mutation record")

    expect(binary_path.read_bytes() == original_image, "partial PE instruction write did not restore the full image")
    restored_execution = _execute(binary_path, runtime)
    expect(
        (restored_execution.returncode, restored_execution.stdout, restored_execution.stderr)
        == (original_execution.returncode, original_execution.stdout, original_execution.stderr),
        f"partial PE instruction rollback changed native execution: {original_execution!r} -> {restored_execution!r}",
    )
