"""
Real integration tests for PatternSubstitutionPass.

Exercises the pattern-pool subsystem wired into the mutation pipeline against a
deterministic ELF x86_64 fixture. No mocks: a real binary is compiled, mutated,
and validated end-to-end.
"""

import importlib.util
import json
import platform
import shutil
import sys
from io import StringIO
from pathlib import Path

import pytest

from tests.utils.assertions import expect
from tests.utils.field_names import MUTATION_NAME_KEY

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)

from r2morph import MorphEngine
from r2morph.core.binary import Binary
from r2morph.core.engine_run import EngineRunOptions
from r2morph.mutations.pattern_integration import PatternMatchIntegration
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.pattern_types import Instruction
from r2morph.utils.logging import setup_logging
from tests.integration.elf_emulator import emulate_exit_code
from tests.utils.process import run_command

_LINUX_X86_64 = "x86_64"
_EXPECTED_NATIVE_EXIT = 42
_NATIVE_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    xor %ebp, %ebp
    mov $42, %r8
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start

.global target
.type target,@function
target:
    mov %r8, %r9
    mov %r9d, %eax
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
"""


def test_enumerate_substitutions_reports_per_match_edits_without_mutating():
    instructions = [
        {"addr": 0x1000, "mnemonic": "mov", "disasm": "mov eax, 0", "size": 5},
        {"addr": 0x1005, "mnemonic": "xor", "disasm": "xor ebx, ebx", "size": 2},
    ]
    integration = PatternMatchIntegration()

    edits = integration.enumerate_substitutions(instructions)

    expect(edits, "expected at least one pattern match on the sample instructions")
    expect(all(set(e) == {"pool", "index", "length", "replacement"} for e in edits))
    expect(all(0 <= e["index"] < len(instructions) for e in edits))
    # The input list must be untouched (enumerate is non-mutating).
    expect(instructions[0]["disasm"] == "mov eax, 0")


def test_pattern_substitution_rejects_lea_memory_as_register_move() -> None:
    instructions = [
        {"addr": 0x1000, "mnemonic": "lea", "disasm": "lea rbx, [rsp - 0x10]", "size": 5},
        {"addr": 0x1005, "mnemonic": "ret", "disasm": "ret", "size": 1},
    ]

    edits = PatternMatchIntegration().enumerate_substitutions(instructions)

    expect(all(edit["pool"] != "lea_off" for edit in edits))


def test_pattern_substitution_move_replacement_does_not_use_stack_side_effects() -> None:
    instructions = [
        Instruction(
            address=0x1000,
            mnemonic="mov",
            operand_1="rax",
            operand_2="rbx",
            operand_3="",
            operand_str="rax, rbx",
            bytes="",
            type="mov",
            opcode="mov rax, rbx",
        )
    ]

    edits = PatternMatchIntegration().enumerate_substitutions(instructions)

    expect(all(not any(ins.mnemonic in {"push", "pop"} for ins in edit["replacement"]) for edit in edits))


def test_pattern_substitution_rejects_flag_incompatible_replacement() -> None:
    mutation_pass = PatternSubstitutionPass({"probability": 1.0})
    original = {"disasm": "mov eax, 0"}
    replacement = [
        Instruction(
            address=0,
            mnemonic="xor",
            operand_1="eax",
            operand_2="eax",
            operand_3="",
            operand_str="eax, eax",
            bytes="",
            type="xor",
            opcode="xor eax, eax",
        )
    ]

    expect(not mutation_pass._preserves_flags(original, replacement))


def test_pattern_substitution_uses_preassembled_raw_bytes(deterministic_pattern_subst_elf):
    junk = Instruction(
        mnemonic="db",
        bytes="9090c3",
        type="db",
        opcode="; junk code (3 bytes)",
    )

    with Binary(deterministic_pattern_subst_elf) as binary:
        assembled = PatternSubstitutionPass()._assemble_replacement(binary, 0, [junk])

    expect(assembled == bytes.fromhex("9090c3"))


def test_pattern_substitution_produces_valid_size_reducing_mutations(
    deterministic_pattern_subst_elf,
):
    with MorphEngine(config={"seed": 1337}) as engine:
        engine.load_binary(deterministic_pattern_subst_elf).analyze()
        engine.add_mutation(PatternSubstitutionPass(config={"probability": 1.0, "max_substitutions_per_function": 20}))
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=1337))
        report = engine.build_report(result)

    expect(not (result["total_mutations"] <= 0))
    expect(report["discarded_mutations"] == [])
    expect(all(m[MUTATION_NAME_KEY] == "PatternSubstitution" for m in report["mutations"]))
    expect(all(m["metadata"]["validation_passed"] is True for m in report["mutations"]))
    expect(report["pass_support"]["PatternSubstitution"]["stability"] == "experimental")


def test_pattern_substitution_preserves_instruction_region_size(
    deterministic_pattern_subst_elf,
):
    with MorphEngine(config={"seed": 7}) as engine:
        engine.load_binary(deterministic_pattern_subst_elf).analyze()
        engine.add_mutation(PatternSubstitutionPass(config={"probability": 1.0}))
        result = engine.run(EngineRunOptions(validation_mode="structural", seed=7))
        report = engine.build_report(result)

    # Every mutation rewrites a region in place: the mutated byte span must equal
    # the original span (NOP-padded), never grow or shrink the binary.
    for mutation in report["mutations"]:
        span = mutation["end_address"] - mutation["start_address"] + 1
        expect(len(bytes.fromhex(mutation["original_bytes"])) == span)
        expect(len(bytes.fromhex(mutation["mutated_bytes"])) == span)


def test_pattern_substitution_records_each_instruction_once(deterministic_pattern_subst_elf):
    with Binary(deterministic_pattern_subst_elf, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 1337})
        mutation_pass.apply(binary)

    start_addresses = [record.start_address for record in mutation_pass.get_records()]
    expect(len(start_addresses) == len(set(start_addresses)))


def test_pattern_substitution_instruction_details_are_debug_only(deterministic_pattern_subst_elf, tmp_path):
    log_stream = StringIO()
    setup_logging("DEBUG", stream=log_stream, environ={"R2MORPH_LOG_FORMAT": "json"})
    binary_path = tmp_path / "pattern_substitution"
    shutil.copyfile(deterministic_pattern_subst_elf, binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        stats = PatternSubstitutionPass({"probability": 1.0, "seed": 1337}).apply(binary)

    events = [json.loads(line) for line in log_stream.getvalue().splitlines()]
    details = [event for event in events if event["message"].startswith("Pattern-substituted ")]
    expect(stats["mutations_applied"] > 0 and details and all(event["level"] == "DEBUG" for event in details))


def test_pattern_substitution_preserves_flag_live_fixture_exit(tmp_path):
    source = Path("fixtures/dataset/elf_vm_arith_x86_64")
    mutated = tmp_path / "pattern_flag_live"
    shutil.copyfile(source, mutated)
    before = emulate_exit_code(mutated)

    with Binary(mutated, writable=True) as binary:
        stats = PatternSubstitutionPass({"probability": 1.0, "seed": 20260912}).apply(binary)
        binary.save()

    expect(stats["mutations_applied"] == 0 and emulate_exit_code(mutated) == before)


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_preserves_native_elf_x86_64_result(tmp_path: Path) -> None:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires a native x86-64 compiler")

    source = tmp_path / "pattern-native.S"
    original = tmp_path / "pattern-original"
    mutated = tmp_path / "pattern-mutated"
    source.write_text(_NATIVE_ASSEMBLY)
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(original)],
        check=True,
        capture_output=True,
    )
    original_result = run_command([str(original)], capture_output=True)
    shutil.copyfile(original, mutated)
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337})

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(mutated)], capture_output=True)
    records = mutation_pass.get_records()
    expect(result["mutations_applied"] == 1, f"expected one register-move substitution: {result!r}")
    expect(
        len(records) == 1 and records[0].function_address == target["addr"],
        f"substitution targeted an unexpected function: {records!r}, target={target!r}",
    )
    expect(
        original_result.returncode == mutated_result.returncode == _EXPECTED_NATIVE_EXIT
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        "native ELF x86-64 substitution changed process observables: "
        f"original={original_result!r}, mutated={mutated_result!r}",
    )
